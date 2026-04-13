<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Security\Passport;

use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\BadgeInterface;

/**
 * Passport badge that carries the fully parsed certificate into the security layer.
 *
 * Downstream event listeners and voters can read this badge from the Passport
 * to perform certificate-based access decisions without re-parsing the PEM.
 */
final class CertificateBadge implements BadgeInterface
{
    private bool $resolved = false;

    public function __construct(
        private readonly ParsedCertificate $certificate,
    ) {
    }

    public function getCertificate(): ParsedCertificate
    {
        return $this->certificate;
    }

    public function isResolved(): bool
    {
        return $this->resolved;
    }

    public function markResolved(): void
    {
        $this->resolved = true;
    }
}
