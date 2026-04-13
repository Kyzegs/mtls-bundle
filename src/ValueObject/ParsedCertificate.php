<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\ValueObject;

final class ParsedCertificate
{
    /**
     * @param array<string, mixed>        $subject
     * @param array<string, mixed>        $issuer
     * @param array<string, list<string>> $subjectAltNames
     */
    public function __construct(
        public readonly string $pem,
        public readonly array $subject,
        public readonly array $issuer,
        public readonly ?string $serialNumber,
        public readonly array $subjectAltNames,
        public readonly ?string $commonName,
    ) {
    }

    public function subjectValue(string $key): mixed
    {
        return $this->subject[$key] ?? null;
    }

    public function issuerValue(string $key): mixed
    {
        return $this->issuer[$key] ?? null;
    }

    /**
     * Returns all values for the given SAN type (e.g. 'DNS', 'URI', 'email').
     *
     * @return list<string>
     */
    public function subjectAltName(string $type): array
    {
        return $this->subjectAltNames[$type] ?? [];
    }
}
