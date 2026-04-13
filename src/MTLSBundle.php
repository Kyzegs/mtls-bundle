<?php

declare(strict_types=1);

namespace Kyzegs\MTLSBundle;

use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

/**
 * MTLSBundle — Symfony mTLS client certificate authentication bundle.
 *
 * Registers all services and exposes the `mtls` configuration tree.
 * Uses the modern AbstractBundle API (Symfony 6.1+).
 *
 * Example configuration (config/packages/mtls.yaml):
 *
 *   mtls:
 *     enabled: true
 *     certificate_server_key: 'SSL_CLIENT_CERT'
 *     verify_server_key:      'SSL_CLIENT_VERIFY'
 *     allowed_verify_values:  ['SUCCESS']
 *     request_attribute_certificate: '_mtls_certificate'
 */
final class MTLSBundle extends AbstractBundle
{
    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->booleanNode('enabled')
                    ->defaultTrue()
                    ->info('Set to false to disable the mTLS authenticator entirely.')
                ->end()
                ->scalarNode('certificate_server_key')
                    ->defaultValue('SSL_CLIENT_CERT')
                    ->info('The server variable key containing the raw PEM-encoded client certificate.')
                ->end()
                ->scalarNode('verify_server_key')
                    ->defaultValue('SSL_CLIENT_VERIFY')
                    ->info('The server variable key containing the TLS certificate verification status.')
                ->end()
                ->arrayNode('allowed_verify_values')
                    ->scalarPrototype()->end()
                    ->defaultValue(['SUCCESS'])
                    ->info('Accepted values for the verify server variable. Requests with other values are rejected.')
                ->end()
                ->scalarNode('request_attribute_certificate')
                    ->defaultValue('_mtls_certificate')
                    ->info('The request attribute key under which the ParsedCertificate is stored after successful authentication.')
                ->end()
            ->end();
    }

    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $container->parameters()
            ->set('mtls.enabled', $config['enabled'])
            ->set('mtls.certificate_server_key', $config['certificate_server_key'])
            ->set('mtls.verify_server_key', $config['verify_server_key'])
            ->set('mtls.allowed_verify_values', $config['allowed_verify_values'])
            ->set('mtls.request_attribute_certificate', $config['request_attribute_certificate']);

        $container->import(__DIR__ . '/../config/services.php');
    }
}
