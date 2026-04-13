<?php

declare(strict_types=1);

use Kyzegs\MTLSBundle\Contract\CertificateUserResolverInterface;
use Kyzegs\MTLSBundle\Security\Authenticator\MTLSAuthenticator;
use Kyzegs\MTLSBundle\Security\User\DefaultCertificateUserResolver;
use Kyzegs\MTLSBundle\Service\CertificateExtractor;
use Kyzegs\MTLSBundle\Service\CertificateParser;
use Kyzegs\MTLSBundle\Service\CertificateValidator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

return static function (ContainerConfigurator $container): void {
    $services = $container->services()
        ->defaults()
        ->autowire()
        ->autoconfigure()
        ->private();

    $services->set(CertificateExtractor::class);
    $services->set(CertificateParser::class);
    $services->set(CertificateValidator::class);
    $services->set(DefaultCertificateUserResolver::class);

    // Alias the interface to the default implementation.
    // Override this alias in your application's services.yaml (or via a
    // domain bundle) to plug in a different resolver without touching the
    // authenticator service definition.
    $services->alias(CertificateUserResolverInterface::class, DefaultCertificateUserResolver::class)
        ->public();

    $services->set(MTLSAuthenticator::class);
};
