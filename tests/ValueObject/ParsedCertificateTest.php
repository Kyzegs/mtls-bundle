<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\ValueObject;

use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ParsedCertificateTest extends TestCase
{
    private ParsedCertificate $certificate;

    protected function setUp(): void
    {
        $this->certificate = new ParsedCertificate(
            pem: '-----BEGIN CERTIFICATE-----stub-----END CERTIFICATE-----',
            subject: ['CN' => 'Test Client', 'O' => 'Test Org', 'C' => 'NL'],
            issuer: ['CN' => 'Test CA', 'O' => 'Test CA Org'],
            serialNumber: 'AABBCCDD',
            subjectAltNames: [
                'DNS' => ['test.example.com', 'alt.example.com'],
                'URI' => ['https://example.com/client'],
                'email' => ['client@example.com'],
            ],
            commonName: 'Test Client',
        );
    }

    // ─── Constructor / properties ────────────────────────────────────────────

    #[Test]
    public function it_exposes_the_raw_pem(): void
    {
        $this->assertSame('-----BEGIN CERTIFICATE-----stub-----END CERTIFICATE-----', $this->certificate->pem);
    }

    #[Test]
    public function it_exposes_the_subject_array(): void
    {
        $this->assertSame(['CN' => 'Test Client', 'O' => 'Test Org', 'C' => 'NL'], $this->certificate->subject);
    }

    #[Test]
    public function it_exposes_the_issuer_array(): void
    {
        $this->assertSame(['CN' => 'Test CA', 'O' => 'Test CA Org'], $this->certificate->issuer);
    }

    #[Test]
    public function it_exposes_the_serial_number(): void
    {
        $this->assertSame('AABBCCDD', $this->certificate->serialNumber);
    }

    #[Test]
    public function it_accepts_a_null_serial_number(): void
    {
        $cert = new ParsedCertificate('pem', [], [], null, [], null);

        $this->assertNull($cert->serialNumber);
    }

    #[Test]
    public function it_exposes_the_common_name(): void
    {
        $this->assertSame('Test Client', $this->certificate->commonName);
    }

    #[Test]
    public function it_accepts_a_null_common_name(): void
    {
        $cert = new ParsedCertificate('pem', [], [], null, [], null);

        $this->assertNull($cert->commonName);
    }

    // ─── subjectValue ────────────────────────────────────────────────────────

    #[Test]
    public function subject_value_returns_the_matching_field(): void
    {
        $this->assertSame('Test Client', $this->certificate->subjectValue('CN'));
        $this->assertSame('Test Org', $this->certificate->subjectValue('O'));
        $this->assertSame('NL', $this->certificate->subjectValue('C'));
    }

    #[Test]
    public function subject_value_returns_null_for_missing_key(): void
    {
        $this->assertNull($this->certificate->subjectValue('NONEXISTENT'));
    }

    // ─── issuerValue ─────────────────────────────────────────────────────────

    #[Test]
    public function issuer_value_returns_the_matching_field(): void
    {
        $this->assertSame('Test CA', $this->certificate->issuerValue('CN'));
        $this->assertSame('Test CA Org', $this->certificate->issuerValue('O'));
    }

    #[Test]
    public function issuer_value_returns_null_for_missing_key(): void
    {
        $this->assertNull($this->certificate->issuerValue('NONEXISTENT'));
    }

    // ─── subjectAltName ──────────────────────────────────────────────────────

    #[Test]
    public function subject_alt_name_returns_dns_entries(): void
    {
        $this->assertSame(['test.example.com', 'alt.example.com'], $this->certificate->subjectAltName('DNS'));
    }

    #[Test]
    public function subject_alt_name_returns_uri_entries(): void
    {
        $this->assertSame(['https://example.com/client'], $this->certificate->subjectAltName('URI'));
    }

    #[Test]
    public function subject_alt_name_returns_email_entries(): void
    {
        $this->assertSame(['client@example.com'], $this->certificate->subjectAltName('email'));
    }

    #[Test]
    public function subject_alt_name_returns_empty_array_for_missing_type(): void
    {
        $this->assertSame([], $this->certificate->subjectAltName('IP'));
    }

    #[Test]
    public function subject_alt_name_returns_empty_array_when_no_sans_present(): void
    {
        $cert = new ParsedCertificate('pem', [], [], null, [], null);

        $this->assertSame([], $cert->subjectAltName('DNS'));
    }
}
