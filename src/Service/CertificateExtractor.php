<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Service;

use Kyzegs\MTLSBundle\Exception\MTLSAuthenticationException;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;

use function is_string;
use function trim;

final class CertificateExtractor
{
    public function __construct(
        #[Autowire(param: 'mtls.certificate_server_key')]
        private readonly string $certificateServerKey,
        #[Autowire(param: 'mtls.verify_server_key')]
        private readonly string $verifyServerKey,
    ) {
    }

    /**
     * Extract the raw PEM-encoded certificate string from the request server vars.
     *
     * @throws MTLSAuthenticationException when no certificate data is present
     */
    public function extractPem(Request $request): string
    {
        $value = $request->server->get($this->certificateServerKey);

        if (!is_string($value) || trim($value) === '') {
            throw MTLSAuthenticationException::noCertificateProvided();
        }

        return trim($value);
    }

    /**
     * Extract the certificate verify status (e.g. "SUCCESS") from the request server vars.
     * Returns null when the server variable is absent or not a string.
     */
    public function extractVerifyStatus(Request $request): ?string
    {
        $value = $request->server->get($this->verifyServerKey);

        return is_string($value) ? trim($value) : null;
    }
}
