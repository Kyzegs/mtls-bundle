<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Exception;

use Symfony\Component\Security\Core\Exception\AuthenticationException;

final class MTLSAuthenticationException extends AuthenticationException
{
    public static function bundleDisabled(): self
    {
        return new self('mTLS authentication is disabled.');
    }

    public static function noCertificateProvided(): self
    {
        return new self('No client certificate was provided.');
    }

    public static function invalidVerificationStatus(?string $status): self
    {
        return new self(sprintf(
            'Invalid client certificate verification status: "%s".',
            $status ?? 'null',
        ));
    }

    public static function invalidCertificate(): self
    {
        return new self('Unable to parse the client certificate.');
    }

    public static function userNotResolved(): self
    {
        return new self('No security user could be resolved from the certificate.');
    }
}
