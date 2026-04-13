<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle\Security\Authenticator;

use Kyzegs\MTLSBundle\Contract\CertificateUserResolverInterface;
use Kyzegs\MTLSBundle\Exception\MTLSAuthenticationException;
use Kyzegs\MTLSBundle\Security\Passport\CertificateBadge;
use Kyzegs\MTLSBundle\Service\CertificateExtractor;
use Kyzegs\MTLSBundle\Service\CertificateParser;
use Kyzegs\MTLSBundle\Service\CertificateValidator;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

/**
 * Symfony security authenticator for mTLS (mutual TLS) client certificates.
 *
 * Prerequisites (handled by the web server, NOT this bundle):
 *   - The TLS handshake must already have verified the client certificate.
 *   - The web server must forward the raw PEM via the configured server key
 *     (default: SSL_CLIENT_CERT) and the verification status via the verify key
 *     (default: SSL_CLIENT_VERIFY).
 *
 * Multiple resolver implementations can be used in the same application by
 * registering multiple named authenticator services — each wired to a different
 * CertificateUserResolverInterface implementation — and assigning them to
 * separate firewalls in security.yaml.
 */
final class MTLSAuthenticator extends AbstractAuthenticator
{
    public function __construct(
        #[Autowire(param: 'mtls.enabled')]
        private readonly bool $enabled,
        private readonly CertificateExtractor $extractor,
        private readonly CertificateParser $parser,
        private readonly CertificateValidator $validator,
        private readonly CertificateUserResolverInterface $userResolver,
        #[Autowire(param: 'mtls.request_attribute_certificate')]
        private readonly string $requestAttributeCertificate,
    ) {
    }

    /**
     * This authenticator applies whenever the bundle is enabled AND the incoming
     * request carries a client certificate server variable.
     */
    public function supports(Request $request): ?bool
    {
        if (!$this->enabled) {
            return false;
        }

        return $request->server->has('SSL_CLIENT_CERT');
    }

    public function authenticate(Request $request): SelfValidatingPassport
    {
        $verifyStatus = $this->extractor->extractVerifyStatus($request);
        $this->validator->validateVerifyStatus($verifyStatus);

        $pem = $this->extractor->extractPem($request);
        $certificate = $this->parser->parse($pem);

        if ($certificate === null) {
            throw MTLSAuthenticationException::invalidCertificate();
        }

        $user = $this->userResolver->resolve($certificate);

        if (!$user instanceof UserInterface) {
            throw MTLSAuthenticationException::userNotResolved();
        }

        // Store the parsed certificate as a request attribute so controllers,
        // listeners, and decorators can access it without re-parsing.
        $request->attributes->set($this->requestAttributeCertificate, $certificate);

        $badge = new CertificateBadge($certificate);
        $badge->markResolved();

        return new SelfValidatingPassport(
            new UserBadge(
                $user->getUserIdentifier(),
                static fn (): UserInterface => $user,
            ),
            [$badge],
        );
    }

    public function onAuthenticationSuccess(Request $request, $token, string $firewallName): ?Response
    {
        // Return null to allow the request to continue to the controller.
        return null;
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): ?Response
    {
        return new JsonResponse(
            [
                'type' => 'https://tools.ietf.org/html/rfc8705',
                'title' => 'mTLS authentication failed',
                'detail' => $exception->getMessageKey(),
            ],
            Response::HTTP_UNAUTHORIZED,
        );
    }
}
