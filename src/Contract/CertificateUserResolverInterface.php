<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Contract;

use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use Symfony\Component\Security\Core\User\UserInterface;

interface CertificateUserResolverInterface
{
    /**
     * Resolve a security user from the parsed certificate.
     *
     * Return null when no user can be derived from the given certificate data.
     * The authenticator will convert a null return into an authentication failure.
     */
    public function resolve(ParsedCertificate $certificate): ?UserInterface;
}
