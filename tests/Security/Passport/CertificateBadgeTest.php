<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Security\Passport;

use Kyzegs\MTLSBundle\Security\Passport\CertificateBadge;
use Kyzegs\MTLSBundle\Tests\Fixtures\CertificateFixtures;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\BadgeInterface;

final class CertificateBadgeTest extends TestCase
{
    #[Test]
    public function it_implements_badge_interface(): void
    {
        $badge = new CertificateBadge(CertificateFixtures::parsedCertificate());

        $this->assertInstanceOf(BadgeInterface::class, $badge);
    }

    #[Test]
    public function it_exposes_the_certificate(): void
    {
        $certificate = CertificateFixtures::parsedCertificate();
        $badge = new CertificateBadge($certificate);

        $this->assertSame($certificate, $badge->getCertificate());
    }

    #[Test]
    public function it_is_not_resolved_by_default(): void
    {
        $badge = new CertificateBadge(CertificateFixtures::parsedCertificate());

        $this->assertFalse($badge->isResolved());
    }

    #[Test]
    public function mark_resolved_sets_the_badge_as_resolved(): void
    {
        $badge = new CertificateBadge(CertificateFixtures::parsedCertificate());
        $badge->markResolved();

        $this->assertTrue($badge->isResolved());
    }

    #[Test]
    public function mark_resolved_is_idempotent(): void
    {
        $badge = new CertificateBadge(CertificateFixtures::parsedCertificate());
        $badge->markResolved();
        $badge->markResolved();

        $this->assertTrue($badge->isResolved());
    }

    #[Test]
    public function each_badge_instance_has_independent_resolved_state(): void
    {
        $cert = CertificateFixtures::parsedCertificate();
        $badgeA = new CertificateBadge($cert);
        $badgeB = new CertificateBadge($cert);

        $badgeA->markResolved();

        $this->assertTrue($badgeA->isResolved());
        $this->assertFalse($badgeB->isResolved());
    }
}
