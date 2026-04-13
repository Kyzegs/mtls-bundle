<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Security\User;

use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use Symfony\Component\Security\Core\User\UserInterface;

final class MTLSUser implements UserInterface
{
    /**
     * @param list<string> $roles
     */
    public function __construct(
        private readonly string $userIdentifier,
        private readonly ParsedCertificate $certificate,
        private readonly array $roles = ['ROLE_MTLS'],
    ) {
    }

    public function getUserIdentifier(): string
    {
        return $this->userIdentifier;
    }

    public function getCertificate(): ParsedCertificate
    {
        return $this->certificate;
    }

    /**
     * @return list<string>
     */
    public function getRoles(): array
    {
        return $this->roles;
    }

    public function eraseCredentials(): void
    {
        // No sensitive data to erase — the certificate is a public key artefact.
    }
}
