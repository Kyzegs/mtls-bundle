<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Exception;

use Kyzegs\MTLSBundle\Exception\MTLSAuthenticationException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

final class MTLSAuthenticationExceptionTest extends TestCase
{
    #[Test]
    public function it_extends_authentication_exception(): void
    {
        $exception = MTLSAuthenticationException::bundleDisabled();

        $this->assertInstanceOf(AuthenticationException::class, $exception);
    }

    #[Test]
    public function bundle_disabled_returns_correct_message(): void
    {
        $exception = MTLSAuthenticationException::bundleDisabled();

        $this->assertSame('mTLS authentication is disabled.', $exception->getMessage());
    }

    #[Test]
    public function no_certificate_provided_returns_correct_message(): void
    {
        $exception = MTLSAuthenticationException::noCertificateProvided();

        $this->assertSame('No client certificate was provided.', $exception->getMessage());
    }

    #[Test]
    public function invalid_verification_status_includes_the_status_value(): void
    {
        $exception = MTLSAuthenticationException::invalidVerificationStatus('FAILED');

        $this->assertSame(
            'Invalid client certificate verification status: "FAILED".',
            $exception->getMessage(),
        );
    }

    #[Test]
    public function invalid_verification_status_renders_null_as_literal_null(): void
    {
        $exception = MTLSAuthenticationException::invalidVerificationStatus(null);

        $this->assertSame(
            'Invalid client certificate verification status: "null".',
            $exception->getMessage(),
        );
    }

    #[Test]
    public function invalid_verification_status_includes_empty_string(): void
    {
        $exception = MTLSAuthenticationException::invalidVerificationStatus('');

        $this->assertSame(
            'Invalid client certificate verification status: "".',
            $exception->getMessage(),
        );
    }

    #[Test]
    public function invalid_certificate_returns_correct_message(): void
    {
        $exception = MTLSAuthenticationException::invalidCertificate();

        $this->assertSame('Unable to parse the client certificate.', $exception->getMessage());
    }

    #[Test]
    public function user_not_resolved_returns_correct_message(): void
    {
        $exception = MTLSAuthenticationException::userNotResolved();

        $this->assertSame('No security user could be resolved from the certificate.', $exception->getMessage());
    }

    #[Test]
    public function each_named_constructor_returns_a_distinct_instance(): void
    {
        $a = MTLSAuthenticationException::bundleDisabled();
        $b = MTLSAuthenticationException::bundleDisabled();

        $this->assertNotSame($a, $b);
    }

    #[Test]
    public function exception_is_throwable(): void
    {
        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('No client certificate was provided.');

        throw MTLSAuthenticationException::noCertificateProvided();
    }
}
