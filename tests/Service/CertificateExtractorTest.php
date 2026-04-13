<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Service;

use Kyzegs\MTLSBundle\Exception\MTLSAuthenticationException;
use Kyzegs\MTLSBundle\Service\CertificateExtractor;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class CertificateExtractorTest extends TestCase
{
    private CertificateExtractor $extractor;

    protected function setUp(): void
    {
        $this->extractor = new CertificateExtractor(
            certificateServerKey: 'SSL_CLIENT_CERT',
            verifyServerKey: 'SSL_CLIENT_VERIFY',
        );
    }

    // ─── extractPem — happy paths ─────────────────────────────────────────────

    #[Test]
    public function extract_pem_returns_the_raw_pem_string(): void
    {
        $pem = "-----BEGIN CERTIFICATE-----\nABCDEF\n-----END CERTIFICATE-----";
        $request = $this->requestWith(['SSL_CLIENT_CERT' => $pem]);

        $this->assertSame($pem, $this->extractor->extractPem($request));
    }

    #[Test]
    public function extract_pem_strips_leading_and_trailing_whitespace(): void
    {
        $pem = "-----BEGIN CERTIFICATE-----\nABCDEF\n-----END CERTIFICATE-----";
        $request = $this->requestWith(['SSL_CLIENT_CERT' => "  {$pem}  "]);

        $this->assertSame($pem, $this->extractor->extractPem($request));
    }

    #[Test]
    public function extract_pem_uses_the_configured_server_key(): void
    {
        $extractor = new CertificateExtractor('MY_CUSTOM_CERT_KEY', 'MY_VERIFY_KEY');
        $pem = "-----BEGIN CERTIFICATE-----\nABCDEF\n-----END CERTIFICATE-----";
        $request = $this->requestWith(['MY_CUSTOM_CERT_KEY' => $pem]);

        $this->assertSame($pem, $extractor->extractPem($request));
    }

    // ─── extractPem — unhappy paths ───────────────────────────────────────────

    #[Test]
    public function extract_pem_throws_when_server_variable_is_absent(): void
    {
        $request = $this->requestWith([]);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('No client certificate was provided.');

        $this->extractor->extractPem($request);
    }

    #[Test]
    public function extract_pem_throws_when_server_variable_is_an_empty_string(): void
    {
        $request = $this->requestWith(['SSL_CLIENT_CERT' => '']);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('No client certificate was provided.');

        $this->extractor->extractPem($request);
    }

    #[Test]
    #[DataProvider('provideWhitespaceOnlyValues')]
    public function extract_pem_throws_when_server_variable_is_whitespace_only(string $whitespace): void
    {
        $request = $this->requestWith(['SSL_CLIENT_CERT' => $whitespace]);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('No client certificate was provided.');

        $this->extractor->extractPem($request);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function provideWhitespaceOnlyValues(): array
    {
        return [
            'single space' => [' '],
            'tab'          => ["\t"],
            'newline'      => ["\n"],
            'mixed'        => ["  \t\n  "],
        ];
    }

    #[Test]
    public function extract_pem_throws_when_server_variable_is_an_integer(): void
    {
        // Symfony's ParameterBag stores server variables; simulate a non-string.
        $request = $this->requestWith(['SSL_CLIENT_CERT' => 12345]);

        $this->expectException(MTLSAuthenticationException::class);

        $this->extractor->extractPem($request);
    }

    #[Test]
    public function extract_pem_throws_when_server_variable_is_null(): void
    {
        $request = $this->requestWith(['SSL_CLIENT_CERT' => null]);

        $this->expectException(MTLSAuthenticationException::class);

        $this->extractor->extractPem($request);
    }

    // ─── extractVerifyStatus — happy paths ───────────────────────────────────

    #[Test]
    public function extract_verify_status_returns_the_status_string(): void
    {
        $request = $this->requestWith(['SSL_CLIENT_VERIFY' => 'SUCCESS']);

        $this->assertSame('SUCCESS', $this->extractor->extractVerifyStatus($request));
    }

    #[Test]
    public function extract_verify_status_trims_whitespace(): void
    {
        $request = $this->requestWith(['SSL_CLIENT_VERIFY' => '  SUCCESS  ']);

        $this->assertSame('SUCCESS', $this->extractor->extractVerifyStatus($request));
    }

    #[Test]
    public function extract_verify_status_uses_the_configured_server_key(): void
    {
        $extractor = new CertificateExtractor('MY_CERT_KEY', 'MY_CUSTOM_VERIFY_KEY');
        $request = $this->requestWith(['MY_CUSTOM_VERIFY_KEY' => 'SUCCESS']);

        $this->assertSame('SUCCESS', $extractor->extractVerifyStatus($request));
    }

    // ─── extractVerifyStatus — unhappy paths (null, not exception) ───────────

    #[Test]
    public function extract_verify_status_returns_null_when_absent(): void
    {
        $request = $this->requestWith([]);

        $this->assertNull($this->extractor->extractVerifyStatus($request));
    }

    #[Test]
    public function extract_verify_status_returns_null_when_value_is_not_a_string(): void
    {
        $request = $this->requestWith(['SSL_CLIENT_VERIFY' => 42]);

        $this->assertNull($this->extractor->extractVerifyStatus($request));
    }

    #[Test]
    public function extract_verify_status_returns_empty_string_for_whitespace_only_input(): void
    {
        // Unlike extractPem, extractVerifyStatus does NOT reject blank values—
        // that responsibility belongs to CertificateValidator.
        $request = $this->requestWith(['SSL_CLIENT_VERIFY' => '   ']);

        $this->assertSame('', $this->extractor->extractVerifyStatus($request));
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $serverVars
     */
    private function requestWith(array $serverVars): Request
    {
        return new Request([], [], [], [], [], $serverVars);
    }
}
