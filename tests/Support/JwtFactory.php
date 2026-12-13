<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc\Tests\Support;

use Firebase\JWT\JWT;
use Gemvc\Http\JWTToken;

final class JwtFactory
{
    public const SECRET = 'mesh-auth-gemvc-test-secret-32b!!';

    public const ISSUER = 'https://auth.gemvc.test';

    public const AUDIENCE = 'mesh://gemvc-mesh-lab';

    public static function configureHs256Env(): void
    {
        $_ENV['TOKEN_SECRET'] = self::SECRET;
        $_ENV['TOKEN_ISSUER'] = self::ISSUER;
        $_ENV['TOKEN_VERIFY_ALG'] = 'HS256';
        unset($_ENV['TOKEN_AUDIENCE']);
        $_ENV['ACCESS_TOKEN_VALIDATION_IN_SECONDS'] = '300';
        $_ENV['REFRESH_TOKEN_VALIDATION_IN_SECONDS'] = '3600';
    }

    public static function gemvcAccess(int $userId = 42, ?string $role = 'clerk'): string
    {
        self::configureHs256Env();
        $jwt = new JWTToken();
        $jwt->role = $role;
        $jwt->company_id = 7;
        $jwt->branch_id = 3;

        return $jwt->createAccessToken($userId);
    }

    public static function gemvcAccessWithAudience(int $userId = 42, ?string $role = 'clerk'): string
    {
        self::configureHs256Env();
        $_ENV['TOKEN_AUDIENCE'] = self::AUDIENCE;
        $jwt = new JWTToken();
        $jwt->role = $role;
        $jwt->company_id = 7;
        $jwt->branch_id = 3;

        return $jwt->createAccessToken($userId);
    }

    public static function gemvcRefresh(int $userId = 42): string
    {
        self::configureHs256Env();
        $jwt = new JWTToken();
        $jwt->role = 'clerk';

        return $jwt->createRefreshToken($userId);
    }

    /**
     * @param array<string, mixed> $overrides
     */
    public static function encodeHs256(array $overrides = [], string $secret = self::SECRET): string
    {
        $now = time();
        $payload = array_merge([
            'token_id' => bin2hex(random_bytes(8)),
            'user_id' => 42,
            'company_id' => 7,
            'employee_id' => null,
            'iss' => self::ISSUER,
            'iat' => $now,
            'exp' => $now + 300,
            'type' => 'access',
            'payload' => new \stdClass(),
            'role' => 'clerk',
            'role_id' => null,
            'branch_id' => 3,
        ], $overrides);

        return JWT::encode($payload, $secret, 'HS256');
    }

    /**
     * @param array<string, mixed> $overrides
     */
    public static function encodeRs256(string $privatePem, array $overrides = []): string
    {
        $now = time();
        $payload = array_merge([
            'token_id' => bin2hex(random_bytes(8)),
            'user_id' => 42,
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'iat' => $now,
            'exp' => $now + 300,
            'type' => 'access',
            'role' => 'clerk',
        ], $overrides);

        return JWT::encode($payload, $privatePem, 'RS256');
    }

    /**
     * @return array{private: string, public: string}
     */
    public static function rsaPair(): array
    {
        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($key === false) {
            throw new \RuntimeException('RSA key generation failed.');
        }
        $private = '';
        openssl_pkey_export($key, $private);
        $details = openssl_pkey_get_details($key);
        if ($details === false || !isset($details['key']) || !is_string($details['key'])) {
            throw new \RuntimeException('RSA public key export failed.');
        }

        return ['private' => $private, 'public' => $details['key']];
    }
}
