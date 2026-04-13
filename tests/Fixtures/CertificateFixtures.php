<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Fixtures;

use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;

use function file_put_contents;
use function implode;
use function openssl_csr_new;
use function openssl_csr_sign;
use function openssl_pkey_new;
use function openssl_x509_export;
use function sys_get_temp_dir;
use function unlink;

/**
 * Shared test fixtures for the MTLSBundle test suite.
 *
 * Self-signed certificates are generated once per test run using PHP's
 * built-in OpenSSL extension and then cached in static properties.
 */
final class CertificateFixtures
{
    private static ?string $basicPem = null;
    private static ?string $sanPem = null;

    /**
     * Returns a self-signed PEM certificate with CN, O, and C fields.
     * Cached after the first call.
     */
    public static function basicPem(): string
    {
        if (self::$basicPem !== null) {
            return self::$basicPem;
        }

        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        $csr = openssl_csr_new(
            ['CN' => 'Test Client', 'O' => 'Test Org', 'C' => 'NL'],
            $key,
        );

        $cert = openssl_csr_sign($csr, null, $key, 365);
        openssl_x509_export($cert, $pem);

        return self::$basicPem = $pem;
    }

    /**
     * Returns a self-signed PEM certificate that includes a subjectAltName
     * extension with DNS, URI, and email entries.
     */
    public static function sanPem(): string
    {
        if (self::$sanPem !== null) {
            return self::$sanPem;
        }

        $configFile = sys_get_temp_dir() . '/mtls_bundle_test_san.cnf';
        file_put_contents($configFile, implode("\n", [
            '[req]',
            'distinguished_name = req_dn',
            '[req_dn]',
            '[san]',
            'subjectAltName = DNS:test.example.com, URI:https://example.com/client, email:test@example.com',
        ]));

        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        $csr = openssl_csr_new(
            ['CN' => 'SAN Client', 'O' => 'Test Org', 'C' => 'NL'],
            $key,
            ['config' => $configFile],
        );

        $cert = openssl_csr_sign($csr, null, $key, 365, [
            'config' => $configFile,
            'x509_extensions' => 'san',
        ]);

        openssl_x509_export($cert, $pem);
        @unlink($configFile);

        return self::$sanPem = $pem;
    }

    /**
     * Creates a ParsedCertificate value object directly (without a full
     * PEM-parse cycle) for tests that only need a pre-built object.
     *
     * @param array<string, mixed>        $subject
     * @param array<string, mixed>        $issuer
     * @param array<string, list<string>> $subjectAltNames
     */
    public static function parsedCertificate(
        string $pem = 'stub-pem',
        array $subject = ['CN' => 'Test Client', 'O' => 'Test Org'],
        array $issuer = ['CN' => 'Test CA', 'O' => 'Test CA Org'],
        ?string $serialNumber = 'AABBCCDD',
        array $subjectAltNames = [],
        ?string $commonName = 'Test Client',
    ): ParsedCertificate {
        return new ParsedCertificate(
            pem: $pem,
            subject: $subject,
            issuer: $issuer,
            serialNumber: $serialNumber,
            subjectAltNames: $subjectAltNames,
            commonName: $commonName,
        );
    }
}
