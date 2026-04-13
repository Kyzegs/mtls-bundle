<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Security\User;

use Kyzegs\MTLSBundle\Contract\CertificateUserResolverInterface;
use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Default resolver shipped with the bundle.
 *
 * Maps the certificate's Common Name (CN) to an MTLSUser.
 * Falls back to the serial number when CN is absent.
 *
 * Replace this by aliasing your own CertificateUserResolverInterface
 * implementation in your application's services.yaml — or let a
 * domain-specific bundle (e.g. VoP) do so automatically.
 */
final class DefaultCertificateUserResolver implements CertificateUserResolverInterface
{
    public function resolve(ParsedCertificate $certificate): ?UserInterface
    {
        $identifier = $certificate->commonName ?? $certificate->serialNumber;

        if ($identifier === null) {
            return null;
        }

        return new MTLSUser(
            userIdentifier: $identifier,
            certificate: $certificate,
        );
    }
}
