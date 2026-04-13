<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Service;

use Kyzegs\MTLSBundle\Exception\MTLSAuthenticationException;
use Kyzegs\MTLSBundle\Service\CertificateValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class CertificateValidatorTest extends TestCase
{
    // ─── Happy paths ─────────────────────────────────────────────────────────

    #[Test]
    public function it_passes_when_status_is_in_the_allowed_list(): void
    {
        $validator = new CertificateValidator(['SUCCESS']);

        // Should not throw.
        $validator->validateVerifyStatus('SUCCESS');

        $this->assertTrue(true);
    }

    #[Test]
    public function it_passes_with_multiple_allowed_values(): void
    {
        $validator = new CertificateValidator(['SUCCESS', 'VERIFIED', 'OK']);

        $validator->validateVerifyStatus('VERIFIED');

        $this->assertTrue(true);
    }

    #[Test]
    public function it_passes_for_each_configured_allowed_value(): void
    {
        $validator = new CertificateValidator(['SUCCESS', 'VERIFIED', 'OK']);

        foreach (['SUCCESS', 'VERIFIED', 'OK'] as $status) {
            $validator->validateVerifyStatus($status);
        }

        $this->assertTrue(true);
    }

    // ─── Unhappy paths ───────────────────────────────────────────────────────

    #[Test]
    public function it_throws_for_null_status(): void
    {
        $validator = new CertificateValidator(['SUCCESS']);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('Invalid client certificate verification status: "null".');

        $validator->validateVerifyStatus(null);
    }

    #[Test]
    #[DataProvider('provideInvalidStatuses')]
    public function it_throws_for_a_status_not_in_the_allowed_list(string $status): void
    {
        $validator = new CertificateValidator(['SUCCESS']);

        $this->expectException(MTLSAuthenticationException::class);

        $validator->validateVerifyStatus($status);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function provideInvalidStatuses(): array
    {
        return [
            'FAILED status'  => ['FAILED'],
            'NONE status'    => ['NONE'],
            'empty string'   => [''],
            'lowercase'      => ['success'],
            'mixed case'     => ['Success'],
            'arbitrary text' => ['certificate_expired'],
        ];
    }

    #[Test]
    public function it_throws_when_the_allowed_list_is_empty(): void
    {
        $validator = new CertificateValidator([]);

        $this->expectException(MTLSAuthenticationException::class);

        $validator->validateVerifyStatus('SUCCESS');
    }

    #[Test]
    public function comparison_is_strict_no_type_coercion(): void
    {
        // Ensures in_array(..., strict: true) — 'SUCCESS' must not match '0', '1', etc.
        $validator = new CertificateValidator(['SUCCESS']);

        $this->expectException(MTLSAuthenticationException::class);

        $validator->validateVerifyStatus('1');
    }
}
