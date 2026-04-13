<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Security\User;

use Kyzegs\MTLSBundle\Security\User\DefaultCertificateUserResolver;
use Kyzegs\MTLSBundle\Security\User\MTLSUser;
use Kyzegs\MTLSBundle\Tests\Fixtures\CertificateFixtures;
use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class DefaultCertificateUserResolverTest extends TestCase
{
    private DefaultCertificateUserResolver $resolver;

    protected function setUp(): void
    {
        $this->resolver = new DefaultCertificateUserResolver();
    }

    // ─── Happy paths ─────────────────────────────────────────────────────────

    #[Test]
    public function it_resolves_a_user_using_the_common_name(): void
    {
        $certificate = CertificateFixtures::parsedCertificate(commonName: 'my-client-cn');

        $user = $this->resolver->resolve($certificate);

        $this->assertInstanceOf(MTLSUser::class, $user);
        $this->assertSame('my-client-cn', $user->getUserIdentifier());
    }

    #[Test]
    public function it_falls_back_to_serial_number_when_common_name_is_null(): void
    {
        $certificate = CertificateFixtures::parsedCertificate(
            commonName: null,
            serialNumber: 'DEADBEEF01',
        );

        $user = $this->resolver->resolve($certificate);

        $this->assertInstanceOf(MTLSUser::class, $user);
        $this->assertSame('DEADBEEF01', $user->getUserIdentifier());
    }

    #[Test]
    public function resolved_user_carries_the_original_certificate(): void
    {
        $certificate = CertificateFixtures::parsedCertificate(commonName: 'Test Client');

        /** @var MTLSUser $user */
        $user = $this->resolver->resolve($certificate);

        $this->assertSame($certificate, $user->getCertificate());
    }

    #[Test]
    public function common_name_takes_precedence_over_serial_number(): void
    {
        $certificate = CertificateFixtures::parsedCertificate(
            commonName: 'preferred-cn',
            serialNumber: 'AABBCCDD',
        );

        $user = $this->resolver->resolve($certificate);

        $this->assertSame('preferred-cn', $user->getUserIdentifier());
    }

    // ─── Unhappy paths ───────────────────────────────────────────────────────

    #[Test]
    public function it_returns_null_when_both_common_name_and_serial_number_are_null(): void
    {
        $certificate = new ParsedCertificate(
            pem: 'stub-pem',
            subject: [],
            issuer: [],
            serialNumber: null,
            subjectAltNames: [],
            commonName: null,
        );

        $user = $this->resolver->resolve($certificate);

        $this->assertNull($user);
    }
}
