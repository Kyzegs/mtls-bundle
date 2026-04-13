<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Service;

use Kyzegs\MTLSBundle\Exception\MTLSAuthenticationException;

use Symfony\Component\DependencyInjection\Attribute\Autowire;

use function in_array;

final class CertificateValidator
{
    /**
     * @param list<string> $allowedVerifyValues
     */
    public function __construct(
        #[Autowire(param: 'mtls.allowed_verify_values')]
        private readonly array $allowedVerifyValues,
    ) {
    }

    /**
     * Assert that the TLS verification status forwarded by the web server is acceptable.
     *
     * @throws MTLSAuthenticationException when the status is null or not in the allowed list
     */
    public function validateVerifyStatus(?string $status): void
    {
        if ($status === null || !in_array($status, $this->allowedVerifyValues, true)) {
            throw MTLSAuthenticationException::invalidVerificationStatus($status);
        }
    }
}
