<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Security\User;

use Kyzegs\MTLSBundle\Security\User\MTLSUser;
use Kyzegs\MTLSBundle\Tests\Fixtures\CertificateFixtures;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\User\UserInterface;

final class MTLSUserTest extends TestCase
{
    #[Test]
    public function it_implements_user_interface(): void
    {
        $user = new MTLSUser('client-id', CertificateFixtures::parsedCertificate());

        $this->assertInstanceOf(UserInterface::class, $user);
    }

    #[Test]
    public function it_returns_the_user_identifier(): void
    {
        $user = new MTLSUser('my-client-cn', CertificateFixtures::parsedCertificate());

        $this->assertSame('my-client-cn', $user->getUserIdentifier());
    }

    #[Test]
    public function it_exposes_the_certificate(): void
    {
        $certificate = CertificateFixtures::parsedCertificate();
        $user = new MTLSUser('client-id', $certificate);

        $this->assertSame($certificate, $user->getCertificate());
    }

    #[Test]
    public function it_has_role_mtls_by_default(): void
    {
        $user = new MTLSUser('client-id', CertificateFixtures::parsedCertificate());

        $this->assertSame(['ROLE_MTLS'], $user->getRoles());
    }

    #[Test]
    public function it_accepts_custom_roles(): void
    {
        $user = new MTLSUser(
            'client-id',
            CertificateFixtures::parsedCertificate(),
            ['ROLE_MTLS', 'ROLE_API'],
        );

        $this->assertSame(['ROLE_MTLS', 'ROLE_API'], $user->getRoles());
    }

    #[Test]
    public function it_accepts_an_empty_roles_array(): void
    {
        $user = new MTLSUser('client-id', CertificateFixtures::parsedCertificate(), []);

        $this->assertSame([], $user->getRoles());
    }

    #[Test]
    public function erase_credentials_does_not_throw(): void
    {
        $user = new MTLSUser('client-id', CertificateFixtures::parsedCertificate());

        // The certificate is a public-key artefact — nothing to erase.
        $user->eraseCredentials();

        $this->assertTrue(true); // Assert no exception was thrown.
    }

    #[Test]
    public function certificate_is_still_accessible_after_erase_credentials(): void
    {
        $certificate = CertificateFixtures::parsedCertificate();
        $user = new MTLSUser('client-id', $certificate);
        $user->eraseCredentials();

        $this->assertSame($certificate, $user->getCertificate());
    }
}
