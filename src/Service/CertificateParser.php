<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Service;

use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;

use function array_reduce;
use function is_array;
use function is_string;
use function openssl_x509_parse;
use function preg_match_all;
use function trim;

use const PREG_SET_ORDER;

final class CertificateParser
{
    /**
     * Parse a PEM-encoded X.509 certificate into a structured value object.
     *
     * Returns null when the PEM data cannot be parsed by OpenSSL.
     */
    public function parse(string $pem): ?ParsedCertificate
    {
        $data = openssl_x509_parse($pem, false);

        if ($data === false || !is_array($data)) {
            return null;
        }

        $subject = $this->normalizeDn(
            is_array($data['subject'] ?? null) ? $data['subject'] : [],
        );
        $issuer = $this->normalizeDn(
            is_array($data['issuer'] ?? null) ? $data['issuer'] : [],
        );

        $serialNumber = is_string($data['serialNumberHex'] ?? null)
            ? $data['serialNumberHex']
            : (is_string($data['serialNumber'] ?? null) ? $data['serialNumber'] : null);

        $commonName = is_string($subject['CN'] ?? null) ? $subject['CN'] : null;

        return new ParsedCertificate(
            pem: $pem,
            subject: $subject,
            issuer: $issuer,
            serialNumber: $serialNumber,
            subjectAltNames: $this->parseSubjectAltNames($data['extensions']['subjectAltName'] ?? null),
            commonName: $commonName,
        );
    }

    /**
     * OpenSSL may return either RFC 4514 short keys (CN, O, …) or long names
     * (commonName, organizationName, …) depending on version. Expose both by
     * filling missing short keys from their long equivalents.
     *
     * @param array<string, mixed> $dn
     *
     * @return array<string, mixed>
     */
    private function normalizeDn(array $dn): array
    {
        /** @var array<string, string> $longToShort */
        $longToShort = [
            'commonName' => 'CN',
            'organizationName' => 'O',
            'organizationalUnitName' => 'OU',
            'countryName' => 'C',
            'stateOrProvinceName' => 'ST',
            'localityName' => 'L',
        ];

        foreach ($longToShort as $long => $short) {
            if (!isset($dn[$short]) && isset($dn[$long])) {
                $dn[$short] = $dn[$long];
            }
        }

        return $dn;
    }

    /**
     * Converts a raw SAN extension string such as:
     *   "DNS:example.com, URI:https://example.com/vop?participant=P1, email:foo@bar.com"
     * into a typed map:
     *   ['DNS' => ['example.com'], 'URI' => ['https://...'], 'email' => ['foo@bar.com']]
     *
     * @return array<string, list<string>>
     */
    private function parseSubjectAltNames(mixed $subjectAltName): array
    {
        if (!is_string($subjectAltName) || trim($subjectAltName) === '') {
            return [];
        }

        preg_match_all('/([a-zA-Z]+):([^,]+)/', $subjectAltName, $matches, PREG_SET_ORDER);

        /** @var array<string, list<string>> $result */
        $result = array_reduce(
            $matches,
            static function (array $carry, array $match): array {
                $type = trim($match[1]);
                $value = trim($match[2]);

                $carry[$type] ??= [];
                $carry[$type][] = $value;

                return $carry;
            },
            [],
        );

        return $result;
    }
}
