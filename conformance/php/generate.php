<?php

// Runs every case in ../cases/*.json through bepsvpt/secure-headers 9.1.1 and
// writes ../fixtures/<group>.json with a provenance header.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Bepsvpt\SecureHeaders\Builders\ClearSiteDataBuilder;
use Bepsvpt\SecureHeaders\Builders\ContentSecurityPolicyBuilder;
use Bepsvpt\SecureHeaders\Builders\ExpectCertificateTransparencyBuilder;
use Bepsvpt\SecureHeaders\Builders\PermissionsPolicyBuilder;
use Bepsvpt\SecureHeaders\Builders\StrictTransportSecurityBuilder;
use Bepsvpt\SecureHeaders\SecureHeaders;

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$defaultConfigPath = __DIR__ . '/vendor/bepsvpt/secure-headers/config/secure-headers.php';

/** @return array<string, mixed> */
function loadDefaultConfig(string $path): array
{
    /** @var array<string, mixed> $cfg */
    $cfg = require $path;

    return $cfg;
}

/**
 * Recursively merge patch into base. Associative arrays merge recursively;
 * list arrays and scalar/null values replace.
 *
 * @param  array<mixed>  $base
 * @param  array<mixed>  $patch
 * @return array<mixed>
 */
function deepMerge(array $base, array $patch): array
{
    foreach ($patch as $key => $value) {
        if (
            is_array($value)
            && array_key_exists($key, $base)
            && is_array($base[$key])
            && ! array_is_list($value)
            && ! array_is_list($base[$key])
            && $value !== []
        ) {
            $base[$key] = deepMerge($base[$key], $value);
        } else {
            $base[$key] = $value;
        }
    }

    return $base;
}

/**
 * Unset dot-path keys (e.g. "x-powered-by" or "csp.script-src").
 *
 * @param  array<mixed>  $config
 * @param  list<string>  $paths
 * @return array<mixed>
 */
function unsetPaths(array $config, array $paths): array
{
    foreach ($paths as $path) {
        $segments = explode('.', $path);
        $cursor = &$config;
        $last = array_pop($segments);
        $valid = true;
        foreach ($segments as $seg) {
            if (! is_array($cursor) || ! array_key_exists($seg, $cursor)) {
                $valid = false;
                break;
            }
            $cursor = &$cursor[$seg];
        }
        if ($valid && is_array($cursor) && $last !== null) {
            unset($cursor[$last]);
        }
        unset($cursor);
    }

    return $config;
}

/**
 * @param  array<string, mixed>  $case
 * @return array<string, mixed>
 */
function resolveConfig(array $case, string $defaultConfigPath): array
{
    $config = ($case['base'] ?? null) === 'defaults'
        ? loadDefaultConfig($defaultConfigPath)
        : [];

    if (isset($case['config']) && is_array($case['config'])) {
        $config = deepMerge($config, $case['config']);
    }

    if (isset($case['unset']) && is_array($case['unset'])) {
        $config = unsetPaths($config, $case['unset']);
    }

    return $config;
}

/**
 * @param  array<string, string>  $headers
 * @return array{entries: list<array{0: string, 1: string}>, headers: object}
 */
function formatHeaders(array $headers): array
{
    $entries = [];
    foreach ($headers as $name => $value) {
        $entries[] = [(string) $name, (string) $value];
    }

    return [
        'entries' => $entries,
        'headers' => (object) $headers,
    ];
}

/**
 * @param  array<string, mixed>  $case
 */
function dispatch(array $case, string $defaultConfigPath): mixed
{
    // Always start each case with clean static nonces.
    SecureHeaders::removeNonce();

    return match ($case['fn']) {
        'headers' => (static function () use ($case, $defaultConfigPath): array {
            $config = resolveConfig($case, $defaultConfigPath);
            $headers = (new SecureHeaders($config))->headers();
            SecureHeaders::removeNonce();

            return formatHeaders($headers);
        })(),
        'from_file_defaults' => (static function () use ($defaultConfigPath): array {
            $headers = SecureHeaders::fromFile($defaultConfigPath)->headers();
            SecureHeaders::removeNonce();

            return formatHeaders($headers);
        })(),
        'from_file_missing' => (static function (): array {
            try {
                SecureHeaders::fromFile(__DIR__ . '/does-not-exist.php');

                return ['throws' => false];
            } catch (InvalidArgumentException $e) {
                return [
                    'throws' => true,
                    'exception' => InvalidArgumentException::class,
                    'contains_does_not_exist' => str_contains($e->getMessage(), 'does not exist.'),
                ];
            }
        })(),
        'csp' => (new ContentSecurityPolicyBuilder($case['config'] ?? []))->get(),
        'hsts' => (new StrictTransportSecurityBuilder($case['config'] ?? []))->get(),
        'permissions_policy' => (new PermissionsPolicyBuilder($case['config'] ?? []))->get(),
        'clear_site_data' => (new ClearSiteDataBuilder($case['config'] ?? []))->get(),
        'expect_ct' => (new ExpectCertificateTransparencyBuilder($case['config'] ?? []))->get(),
        'nonce_lifecycle' => dispatchNonceLifecycle($case, $defaultConfigPath),
        default => throw new InvalidArgumentException("unknown fn {$case['fn']}"),
    };
}

/**
 * Runs deterministic behavioral assertions on PHP's nonce() / csp_nonce() / removeNonce()
 * without embedding random nonce strings in the committed fixture.
 *
 * @param  array<string, mixed>  $case
 * @return array<string, mixed>
 */
function dispatchNonceLifecycle(array $case, string $defaultConfigPath): array
{
    $cfg = loadDefaultConfig($defaultConfigPath);
    $scenario = (string) ($case['scenario'] ?? '');

    $result = match ($scenario) {
        'script-single' => (static function () use ($cfg): array {
            $nonce = SecureHeaders::nonce();
            $headers = (new SecureHeaders($cfg))->headers();

            return [
                'nonce_len' => strlen($nonce),
                'nonce_valid_base64' => base64_decode($nonce, true) !== false,
                'has_csp' => array_key_exists('Content-Security-Policy', $headers),
                'matches_expected_format' => ($headers['Content-Security-Policy'] ?? null) === sprintf("script-src 'nonce-%s'", $nonce),
            ];
        })(),
        'style-helper' => (static function () use ($cfg): array {
            $nonce = csp_nonce('style');
            $headers = (new SecureHeaders($cfg))->headers();

            return [
                'nonce_len' => strlen($nonce),
                'nonce_valid_base64' => base64_decode($nonce, true) !== false,
                'has_csp' => array_key_exists('Content-Security-Policy', $headers),
                'matches_expected_format' => ($headers['Content-Security-Policy'] ?? null) === sprintf("style-src 'nonce-%s'", $nonce),
            ];
        })(),
        'both-script-and-style' => (static function () use ($cfg): array {
            $script = SecureHeaders::nonce('script');
            $style = SecureHeaders::nonce('style');
            $headers = (new SecureHeaders($cfg))->headers();

            return [
                'distinct' => $script !== $style,
                'matches_expected_format' => ($headers['Content-Security-Policy'] ?? null) === sprintf("script-src 'nonce-%s'; style-src 'nonce-%s'", $script, $style),
            ];
        })(),
        'remove-all' => (static function () use ($cfg): array {
            SecureHeaders::nonce('script');
            SecureHeaders::nonce('style');
            SecureHeaders::removeNonce();
            $headers = (new SecureHeaders($cfg))->headers();

            return [
                'has_csp' => array_key_exists('Content-Security-Policy', $headers),
            ];
        })(),
        'remove-target' => (static function () use ($cfg): array {
            $script = SecureHeaders::nonce('script');
            SecureHeaders::nonce('style');
            SecureHeaders::removeNonce('style');
            $headers = (new SecureHeaders($cfg))->headers();

            return [
                'matches_expected_format' => ($headers['Content-Security-Policy'] ?? null) === sprintf("script-src 'nonce-%s'", $script),
            ];
        })(),
        'remove-specific' => (static function () use ($cfg): array {
            $n1 = SecureHeaders::nonce('script');
            $n2 = SecureHeaders::nonce('script');
            SecureHeaders::removeNonce('script', $n1);
            $headers = (new SecureHeaders($cfg))->headers();

            return [
                'matches_expected_format' => ($headers['Content-Security-Policy'] ?? null) === sprintf("script-src 'nonce-%s'", $n2),
            ];
        })(),
        'cleared-on-destruct' => (static function () use ($cfg): array {
            $n1 = SecureHeaders::nonce('script');
            $h1 = (new SecureHeaders($cfg))->headers();
            $h2 = (new SecureHeaders($cfg))->headers();

            return [
                'first_matches' => ($h1['Content-Security-Policy'] ?? null) === sprintf("script-src 'nonce-%s'", $n1),
                'second_omits_csp' => ! array_key_exists('Content-Security-Policy', $h2),
            ];
        })(),
        default => throw new InvalidArgumentException("unknown nonce_lifecycle scenario {$scenario}"),
    };

    SecureHeaders::removeNonce();

    return $result;
}

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true, flags: JSON_THROW_ON_ERROR);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$caseFiles = glob($casesDir . '/*.json') ?: [];
sort($caseFiles);

foreach ($caseFiles as $file) {
    $group = basename($file, '.json');
    $cases = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($cases['cases'] as $case) {
        $out[] = ['id' => $case['id'], 'out' => dispatch($case, $defaultConfigPath)];
    }
    $fixture = [
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents(
        "$outDir/$group.json",
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n"
    );
}
