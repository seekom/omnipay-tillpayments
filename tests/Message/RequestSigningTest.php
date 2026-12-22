<?php

namespace Omnipay\TillPayments\Message;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Symfony\Component\HttpFoundation\Request as HttpRequest;

/**
 * Every request to Till's API must carry a valid X-Signature, so it keeps working when Till enforces request
 * signing (connector setting "API: Enable Request Signing").
 */
class RequestSigningTest extends TestCase
{
    private const SECRET = 'test-shared-secret';

    /** @var array */
    private $history;

    private function client(): Client
    {
        $this->history = [];
        $stack = HandlerStack::create(new MockHandler([new Response(200, [], '{"success":true}')]));
        $stack->push(Middleware::history($this->history));

        return new Client(['handler' => $stack]);
    }

    private function parameters(array $extra = []): array
    {
        return $extra + [
            'apiKey' => 'test-api-key',
            'secretKey' => self::SECRET,
            'username' => 'api-user',
            'password' => 'api-password',
            'testMode' => true,
        ];
    }

    private function sentRequest(): RequestInterface
    {
        $this->assertCount(1, $this->history);

        return $this->history[0]['request'];
    }

    /**
     * Till's signature: base64(HMAC-SHA512(secret, method \n sha512(body) \n content-type \n date \n request-uri))
     */
    private function assertSignedByTillRules(RequestInterface $request): void
    {
        $uri = $request->getUri();
        $requestUri = $uri->getPath() . ($uri->getQuery() !== '' ? '?' . $uri->getQuery() : '');
        $stringToSign = implode("\n", [
            $request->getMethod(),
            hash('sha512', (string)$request->getBody()),
            $request->getHeaderLine('Content-Type'),
            $request->getHeaderLine('Date'),
            $requestUri,
        ]);
        $expected = base64_encode(hash_hmac('sha512', $stringToSign, self::SECRET, true));

        $this->assertSame($expected, $request->getHeaderLine('X-Signature'));
        $this->assertSame($request->getHeaderLine('Date'), $request->getHeaderLine('X-Date'));
        $this->assertSame('Basic ' . base64_encode('api-user:api-password'), $request->getHeaderLine('Authorization'));
    }

    public function testSignatureFollowsTillsPublishedExample(): void
    {
        // Worked example from Till's API v3 documentation (signature section).
        $stringToSign = implode("\n", [
            'POST',
            hash('sha512', '{"merchantTransactionId":"2019-09-02-0004","amount":"9.99","currency":"EUR"}'),
            'application/json; charset=utf-8',
            'Tue, 21 Jul 2020 13:15:03 UTC',
            '/api/v3/transaction/my-api-key/debit',
        ]);

        $this->assertSame(
            'nL+8FBKWx4/pahYScKs/dRYPBEWjiBalRaWKHGtxLpELmLrgJ/+dSWjt6dZNuu6oF18NyWEU8tXLEVm2mtEapg==',
            base64_encode(hash_hmac('sha512', $stringToSign, 'my-shared-secret', true))
        );
    }

    public function testStatusLookupIsASignedGetWithoutBody(): void
    {
        $request = new TransactionStatusByUuidRequest($this->client(), new HttpRequest());
        $request->initialize($this->parameters(['uuid' => 'abc-123']));
        $request->send();

        $sent = $this->sentRequest();
        $this->assertSame('GET', $sent->getMethod());
        $this->assertSame('', (string)$sent->getBody());
        $this->assertSame('/api/v3/status/test-api-key/getByUuid/abc-123', $sent->getUri()->getPath());
        $this->assertSignedByTillRules($sent);
    }

    public function testTransactionRequestIsASignedPostOfItsJsonBody(): void
    {
        $request = new RefundRequest($this->client(), new HttpRequest());
        $request->initialize($this->parameters([
            'referenceUuid' => 'abc-123',
            'merchantTransactionId' => 'refund-1',
            'amount' => '10.00',
            'currency' => 'NZD',
        ]));
        $request->send();

        $sent = $this->sentRequest();
        $this->assertSame('POST', $sent->getMethod());
        $this->assertNotSame('', (string)$sent->getBody());
        $this->assertSignedByTillRules($sent);
        $this->assertFalse($sent->hasHeader('Shared-Secret'));
    }

    public function testPciDirectRequestKeepsTheHeadersTheCardProxyReSignsWith(): void
    {
        $request = new RefundRequest($this->client(), new HttpRequest());
        $request->initialize($this->parameters([
            'referenceUuid' => 'abc-123',
            'merchantTransactionId' => 'refund-2',
            'amount' => '10.00',
            'currency' => 'NZD',
            'pciDirect' => true,
        ]));
        $request->send();

        $sent = $this->sentRequest();
        $this->assertSignedByTillRules($sent);
        $this->assertSame(self::SECRET, $sent->getHeaderLine('Shared-Secret'));
        $this->assertSame('Sandbox', $sent->getHeaderLine('X-Environment'));
    }
}
