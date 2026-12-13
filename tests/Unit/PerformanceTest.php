<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc\Tests\Unit;

use Gemvc\Http\Auth\Hs256TokenVerifier;
use Gemvc\Mesh\Auth\Gemvc\GemvcJwtAuthenticationProfile;
use Gemvc\Mesh\Auth\Gemvc\GemvcJwtUserAuthenticator;
use Gemvc\Mesh\Auth\Gemvc\Tests\Support\JwtFactory;
use Gemvc\Mesh\Contracts\Delegation\UserAuthenticationPolicy;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use PHPUnit\Framework\TestCase;

final class PerformanceTest extends TestCase
{
    public function testJwtVerificationAndAdapterOverheadAreMeasurable(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE]);
        $verifier = new Hs256TokenVerifier(JwtFactory::SECRET);
        $authenticator = new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::strict(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE]),
            $verifier,
        ));
        $presented = new UnverifiedMaterial('Bearer', $token);
        $rounds = 200;

        $verifyNs = 0;
        for ($i = 0; $i < $rounds; $i++) {
            $started = hrtime(true);
            $verifier->decode($token);
            $verifyNs += hrtime(true) - $started;
        }

        $adapterNs = 0;
        for ($i = 0; $i < $rounds; $i++) {
            $started = hrtime(true);
            $authenticator->authenticate($presented);
            $adapterNs += hrtime(true) - $started;
        }

        $verifyUs = $verifyNs / $rounds / 1000;
        $adapterUs = $adapterNs / $rounds / 1000;
        $report = sys_get_temp_dir() . '/mesh-auth-gemvc-perf.json';
        file_put_contents($report, json_encode([
            'rounds' => $rounds,
            'jwt_decode_mean_us' => round($verifyUs, 3),
            'adapter_authenticate_mean_us' => round($adapterUs, 3),
            'adapter_minus_decode_mean_us' => round($adapterUs - $verifyUs, 3),
        ], JSON_PRETTY_PRINT));
        fwrite(STDOUT, (string) file_get_contents($report));
        self::assertFileExists($report);
        self::assertGreaterThan(0, $verifyUs);
        self::assertGreaterThan(0, $adapterUs);
    }
}
