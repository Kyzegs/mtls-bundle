<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Service;

use Kyzegs\MTLSBundle\Service\CertificateParser;
use Kyzegs\MTLSBundle\Tests\Fixtures\CertificateFixtures;
use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class CertificateParserTest extends TestCase
{
    private CertificateParser $parser;

    protected function setUp(): void
    {
        $this->parser = new CertificateParser();
    }

    // ─── Successful parsing ───────────────────────────────────────────────────

    #[Test]
    public function it_returns_a_parsed_certificate_from_a_valid_pem(): void
    {
        $result = $this->parser->parse(CertificateFixtures::basicPem());

        $this->assertInstanceOf(ParsedCertificate::class, $result);
    }

    #[Test]
    public function it_preserves_the_original_pem_on_the_value_object(): void
    {
        $pem = CertificateFixtures::basicPem();

        $result = $this->parser->parse($pem);

        $this->assertSame($pem, $result->pem);
    }

    #[Test]
    public function it_extracts_the_common_name_from_the_subject(): void
    {
        $result = $this->parser->parse(CertificateFixtures::basicPem());

        $this->assertSame('Test Client', $result->commonName);
    }

    #[Test]
    public function it_populates_the_subject_array(): void
    {
        $result = $this->parser->parse(CertificateFixtures::basicPem());

        $this->assertSame('Test Client', $result->subjectValue('CN'));
        $this->assertSame('Test Org', $result->subjectValue('O'));
    }

    #[Test]
    public function it_populates_the_issuer_array(): void
    {
        // Self-signed certificate: issuer == subject.
        $result = $this->parser->parse(CertificateFixtures::basicPem());

        $this->assertSame('Test Client', $result->issuerValue('CN'));
        $this->assertSame('Test Org', $result->issuerValue('O'));
    }

    #[Test]
    public function it_populates_the_serial_number(): void
    {
        $result = $this->parser->parse(CertificateFixtures::basicPem());

        $this->assertNotNull($result->serialNumber);
        $this->assertIsString($result->serialNumber);
    }

    // ─── Subject Alternative Names ───────────────────────────────────────────

    #[Test]
    public function it_parses_subject_alt_names_from_a_cert_that_has_them(): void
    {
        $result = $this->parser->parse(CertificateFixtures::sanPem());

        $this->assertNotEmpty($result->subjectAltNames);
    }

    #[Test]
    public function it_extracts_the_dns_san_entries(): void
    {
        $result = $this->parser->parse(CertificateFixtures::sanPem());

        $this->assertContains('test.example.com', $result->subjectAltName('DNS'));
    }

    #[Test]
    public function it_extracts_the_uri_san_entries(): void
    {
        $result = $this->parser->parse(CertificateFixtures::sanPem());

        $this->assertContains('https://example.com/client', $result->subjectAltName('URI'));
    }

    #[Test]
    public function it_extracts_the_email_san_entries(): void
    {
        $result = $this->parser->parse(CertificateFixtures::sanPem());

        $this->assertContains('test@example.com', $result->subjectAltName('email'));
    }

    #[Test]
    public function it_returns_an_empty_san_map_for_a_cert_without_sans(): void
    {
        $result = $this->parser->parse(CertificateFixtures::basicPem());

        $this->assertSame([], $result->subjectAltNames);
    }

    // ─── Invalid input — unhappy paths ────────────────────────────────────────

    #[Test]
    public function it_returns_null_for_an_empty_string(): void
    {
        $result = $this->parser->parse('');

        $this->assertNull($result);
    }

    #[Test]
    public function it_returns_null_for_a_random_non_pem_string(): void
    {
        $result = $this->parser->parse('this is not a certificate at all');

        $this->assertNull($result);
    }

    #[Test]
    public function it_returns_null_for_a_truncated_pem(): void
    {
        $result = $this->parser->parse("-----BEGIN CERTIFICATE-----\nABCDEF");

        $this->assertNull($result);
    }

    #[Test]
    public function it_returns_null_for_a_pem_with_corrupted_base64_data(): void
    {
        $result = $this->parser->parse(
            "-----BEGIN CERTIFICATE-----\n!!!NOT_BASE64!!!\n-----END CERTIFICATE-----",
        );

        $this->assertNull($result);
    }
}
