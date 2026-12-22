<?php
/**
 * Till Payments Abstract Request
 */

namespace Omnipay\TillPayments\Message;

use Omnipay\Common\CreditCard;
use Omnipay\TillPayments\Customer;

/**
 * Till Abstract Status Request
 *
 * This class forms the base class for all requests that involve pulling transaction status from till payments
 *
 * @link https://gateway.tillpayments.com/documentation/apiv3
 */
abstract class AbstractStatusRequest extends AbstractRequest
{

    /**
     * @return mixed
     */
    public function getUuid()
    {
        return $this->getParameter('uuid');
    }

    /**
     * @param $value
     * @return \Omnipay\Common\Message\AbstractRequest
     */
    public function setUuid($value)
    {
        return $this->setParameter('uuid', $value);
    }

    /**
     * This base data is always there on every transaction request payload
     *
     * @return array
     */
    protected function getBaseData()
    {
        $data = array();

        return $data;
    }

    /**
     * @param mixed $data
     * @return \Omnipay\Common\Message\ResponseInterface|Response
     * @throws \Exception
     */
    public function sendData($data)
    {
        // Status lookups are a GET with no body (the transaction is identified in the URL); they are signed
        // like every other request, so they keep working when Till enforces request signing.
        $httpResponse = $this->httpClient->request('GET', $this->getEndpoint(), [
            'http_errors' => false,
            'headers' => $this->buildSignedHeaders('GET', ''),
            'curl' => $this->getProxyConfig()
        ]);

        return $this->response = new TransactionStatusResponse($this, json_decode($httpResponse->getBody()->getContents(), true));
    }

    /**
     * Get the base endpoint + API key
     *
     * @return string
     */
    public function getEndpoint()
    {
        return $this->getEndpointBase() . 'status/' . $this->getApiKey() . '/';
    }

}
