<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Tests\Security\Authenticator;

use Kyzegs\MTLSBundle\Contract\CertificateUserResolverInterface;
use Kyzegs\MTLSBundle\Exception\MTLSAuthenticationException;
use Kyzegs\MTLSBundle\Security\Authenticator\MTLSAuthenticator;
use Kyzegs\MTLSBundle\Security\Passport\CertificateBadge;
use Kyzegs\MTLSBundle\Security\User\MTLSUser;
use Kyzegs\MTLSBundle\Service\CertificateExtractor;
use Kyzegs\MTLSBundle\Service\CertificateParser;
use Kyzegs\MTLSBundle\Service\CertificateValidator;
use Kyzegs\MTLSBundle\Tests\Fixtures\CertificateFixtures;
use Kyzegs\MTLSBundle\ValueObject\ParsedCertificate;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

final class MTLSAuthenticatorTest extends TestCase
{
    private const CERT_KEY   = 'SSL_CLIENT_CERT';
    private const VERIFY_KEY = 'SSL_CLIENT_VERIFY';
    private const ATTR_KEY   = '_mtls_certificate';

    private CertificateExtractor $extractor;
    private CertificateParser $parser;
    private CertificateValidator $validator;
    private CertificateUserResolverInterface&MockObject $resolver;

    protected function setUp(): void
    {
        $this->extractor = new CertificateExtractor(self::CERT_KEY, self::VERIFY_KEY);
        $this->parser    = new CertificateParser();
        $this->validator = new CertificateValidator(['SUCCESS']);
        $this->resolver  = $this->createMock(CertificateUserResolverInterface::class);
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private function createAuthenticator(bool $enabled = true): MTLSAuthenticator
    {
        return new MTLSAuthenticator(
            enabled: $enabled,
            extractor: $this->extractor,
            parser: $this->parser,
            validator: $this->validator,
            userResolver: $this->resolver,
            requestAttributeCertificate: self::ATTR_KEY,
        );
    }

    /**
     * @param array<string, mixed> $serverVars
     */
    private function requestWith(array $serverVars): Request
    {
        return new Request([], [], [], [], [], $serverVars);
    }

    private function validRequest(): Request
    {
        return $this->requestWith([
            self::CERT_KEY   => CertificateFixtures::basicPem(),
            self::VERIFY_KEY => 'SUCCESS',
        ]);
    }

    private function stubResolverReturnsUser(?string $commonName = 'Test Client'): MTLSUser
    {
        $certificate = CertificateFixtures::parsedCertificate(commonName: $commonName);
        $user = new MTLSUser($commonName ?? 'serial-fallback', $certificate);

        $this->resolver
            ->method('resolve')
            ->willReturn($user);

        return $user;
    }

    // ─── supports() ──────────────────────────────────────────────────────────

    #[Test]
    public function supports_returns_false_when_bundle_is_disabled(): void
    {
        $authenticator = $this->createAuthenticator(enabled: false);
        $request = $this->requestWith([self::CERT_KEY => CertificateFixtures::basicPem()]);

        $this->assertFalse($authenticator->supports($request));
    }

    #[Test]
    public function supports_returns_true_when_enabled_and_ssl_client_cert_is_present(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = $this->requestWith([self::CERT_KEY => CertificateFixtures::basicPem()]);

        $this->assertTrue($authenticator->supports($request));
    }

    #[Test]
    public function supports_returns_false_when_enabled_but_ssl_client_cert_is_absent(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = $this->requestWith([]);

        $this->assertFalse($authenticator->supports($request));
    }

    // ─── authenticate() — success ─────────────────────────────────────────────

    #[Test]
    public function authenticate_returns_a_self_validating_passport_on_success(): void
    {
        $this->stubResolverReturnsUser();
        $authenticator = $this->createAuthenticator();

        $passport = $authenticator->authenticate($this->validRequest());

        $this->assertInstanceOf(SelfValidatingPassport::class, $passport);
    }

    #[Test]
    public function authenticate_includes_a_resolved_certificate_badge(): void
    {
        $this->stubResolverReturnsUser();
        $authenticator = $this->createAuthenticator();

        $passport = $authenticator->authenticate($this->validRequest());

        $badge = $passport->getBadge(CertificateBadge::class);
        $this->assertInstanceOf(CertificateBadge::class, $badge);
        $this->assertTrue($badge->isResolved());
    }

    #[Test]
    public function authenticate_sets_the_parsed_certificate_as_a_request_attribute(): void
    {
        $this->stubResolverReturnsUser();
        $authenticator = $this->createAuthenticator();
        $request = $this->validRequest();

        $authenticator->authenticate($request);

        $attribute = $request->attributes->get(self::ATTR_KEY);
        $this->assertInstanceOf(ParsedCertificate::class, $attribute);
    }

    #[Test]
    public function authenticate_creates_a_user_badge_with_the_resolved_user_identifier(): void
    {
        $user = $this->stubResolverReturnsUser('my-client-cn');
        $authenticator = $this->createAuthenticator();

        $passport = $authenticator->authenticate($this->validRequest());

        $this->assertSame('my-client-cn', $passport->getUser()->getUserIdentifier());
    }

    #[Test]
    public function authenticate_stores_the_certificate_under_the_configured_attribute_key(): void
    {
        $this->stubResolverReturnsUser();
        $extractor = new CertificateExtractor(self::CERT_KEY, self::VERIFY_KEY);
        $authenticator = new MTLSAuthenticator(
            enabled: true,
            extractor: $extractor,
            parser: $this->parser,
            validator: $this->validator,
            userResolver: $this->resolver,
            requestAttributeCertificate: 'custom_cert_attr',
        );
        $request = $this->validRequest();

        $authenticator->authenticate($request);

        $this->assertInstanceOf(ParsedCertificate::class, $request->attributes->get('custom_cert_attr'));
        $this->assertNull($request->attributes->get(self::ATTR_KEY));
    }

    // ─── authenticate() — unhappy paths ──────────────────────────────────────

    #[Test]
    public function authenticate_throws_when_verify_status_is_invalid(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = $this->requestWith([
            self::CERT_KEY   => CertificateFixtures::basicPem(),
            self::VERIFY_KEY => 'FAILED',
        ]);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('Invalid client certificate verification status: "FAILED".');

        $authenticator->authenticate($request);
    }

    #[Test]
    public function authenticate_throws_when_verify_status_is_absent(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = $this->requestWith([
            self::CERT_KEY => CertificateFixtures::basicPem(),
            // SSL_CLIENT_VERIFY intentionally absent → extractor returns null
        ]);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('Invalid client certificate verification status: "null".');

        $authenticator->authenticate($request);
    }

    #[Test]
    public function authenticate_throws_when_pem_is_absent(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = $this->requestWith([
            self::VERIFY_KEY => 'SUCCESS',
            // SSL_CLIENT_CERT intentionally absent
        ]);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('No client certificate was provided.');

        $authenticator->authenticate($request);
    }

    #[Test]
    public function authenticate_throws_when_pem_cannot_be_parsed(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = $this->requestWith([
            self::CERT_KEY   => 'not-a-valid-pem-string',
            self::VERIFY_KEY => 'SUCCESS',
        ]);

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('Unable to parse the client certificate.');

        $authenticator->authenticate($request);
    }

    #[Test]
    public function authenticate_throws_when_user_resolver_returns_null(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(null);

        $authenticator = $this->createAuthenticator();

        $this->expectException(MTLSAuthenticationException::class);
        $this->expectExceptionMessage('No security user could be resolved from the certificate.');

        $authenticator->authenticate($this->validRequest());
    }

    #[Test]
    public function authenticate_does_not_set_request_attribute_on_resolver_failure(): void
    {
        $this->resolver->method('resolve')->willReturn(null);
        $authenticator = $this->createAuthenticator();
        $request = $this->validRequest();

        try {
            $authenticator->authenticate($request);
        } catch (MTLSAuthenticationException) {
        }

        $this->assertFalse($request->attributes->has(self::ATTR_KEY));
    }

    // ─── onAuthenticationSuccess() ────────────────────────────────────────────

    #[Test]
    public function on_authentication_success_returns_null_to_continue_the_request(): void
    {
        $authenticator = $this->createAuthenticator();
        $token = new UsernamePasswordToken(
            new MTLSUser('id', CertificateFixtures::parsedCertificate()),
            'main',
        );

        $response = $authenticator->onAuthenticationSuccess($this->validRequest(), $token, 'main');

        $this->assertNull($response);
    }

    // ─── onAuthenticationFailure() ────────────────────────────────────────────

    #[Test]
    public function on_authentication_failure_returns_a_json_response(): void
    {
        $authenticator = $this->createAuthenticator();
        $exception = MTLSAuthenticationException::noCertificateProvided();

        $response = $authenticator->onAuthenticationFailure($this->requestWith([]), $exception);

        $this->assertInstanceOf(JsonResponse::class, $response);
    }

    #[Test]
    public function on_authentication_failure_returns_http_401(): void
    {
        $authenticator = $this->createAuthenticator();
        $exception = MTLSAuthenticationException::noCertificateProvided();

        $response = $authenticator->onAuthenticationFailure($this->requestWith([]), $exception);

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
    }

    #[Test]
    public function on_authentication_failure_body_contains_the_message_key(): void
    {
        $authenticator = $this->createAuthenticator();
        $exception = MTLSAuthenticationException::noCertificateProvided();

        $response = $authenticator->onAuthenticationFailure($this->requestWith([]), $exception);

        /** @var array<string, string> $body */
        $body = json_decode((string) $response->getContent(), true);

        $this->assertSame('mTLS authentication failed', $body['title']);
        $this->assertSame($exception->getMessageKey(), $body['detail']);
        $this->assertSame('https://tools.ietf.org/html/rfc8705', $body['type']);
    }

    #[Test]
    public function on_authentication_failure_works_for_generic_authentication_exceptions(): void
    {
        $authenticator = $this->createAuthenticator();
        $exception = new AuthenticationException('Generic failure.');

        $response = $authenticator->onAuthenticationFailure($this->requestWith([]), $exception);

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
    }
}
