<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc;

use Firebase\JWT\JWT;
use Gemvc\Http\Request;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\UserAuthenticator;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Clock\SystemClock;

/**
 * Adapter: a verified GEMVC JWT becomes {@see VerifiedUserContext}.
 *
 * Cryptographic verification is {@see \Gemvc\Http\Auth\TokenVerifierInterface} (the same
 * interface {@see \Gemvc\Http\JWTToken} uses). This class does not parse, sign, or verify JWS itself.
 */
final class GemvcJwtUserAuthenticator implements UserAuthenticator
{
    public function __construct(
        private readonly GemvcJwtAuthenticationProfile $profile,
        private readonly InstantClock $clock = new SystemClock(),
    ) {
    }

    public function authenticate(UnverifiedMaterial $presented): VerifiedUserContext
    {
        return $this->authenticateUser($presented)->user;
    }

    public function authenticateRequest(Request $request): GemvcAuthenticatedUser
    {
        return $this->authenticateUser(GemvcBearerExtractor::fromRequest($request));
    }

    public function authenticateUser(UnverifiedMaterial $presented): GemvcAuthenticatedUser
    {
        if (strcasecmp($presented->scheme, GemvcBearerExtractor::SCHEME) !== 0) {
            throw new AuthenticationFailed('Only Bearer access tokens are accepted.');
        }
        $claims = $this->verifiedClaims($presented->material);
        $issuer = $this->requiredIssuer($claims);
        $audience = $this->audience($claims);
        $expiresAt = $this->requiredExpiresAt($claims);
        $this->assertNotBefore($claims);
        $this->assertIssuedAt($claims);
        $this->assertPurpose($claims);
        $userId = $this->requiredUserId($claims);
        $roles = $this->requiredRoles($claims);
        $tenant = $this->profile->tenants->tenant(
            $this->optionalPositiveInt($claims, 'company_id'),
            $this->optionalPositiveInt($claims, 'branch_id'),
        );
        try {
            $user = new VerifiedUserContext($userId, $issuer, $roles, $audience);
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('GEMVC token did not produce a verified user.', 0, $exception);
        }

        return new GemvcAuthenticatedUser($user, $expiresAt, $tenant);
    }

    /**
     * @return array<string, mixed>
     */
    private function verifiedClaims(string $rawToken): array
    {
        $previousLeeway = JWT::$leeway;
        JWT::$leeway = $this->profile->policy->maxClockSkewSeconds;
        try {
            $decoded = $this->profile->verifier->decode($rawToken);
        } catch (\Throwable $exception) {
            throw new AuthenticationFailed('GEMVC token signature or algorithm is not acceptable.', 0, $exception);
        } finally {
            JWT::$leeway = $previousLeeway;
        }

        return get_object_vars($decoded);
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function requiredIssuer(array $claims): string
    {
        $issuer = isset($claims['iss']) && is_string($claims['iss']) ? $claims['iss'] : '';
        if ($issuer === '' || !in_array($issuer, $this->profile->policy->acceptedIssuers, true)) {
            throw new AuthenticationFailed('GEMVC token issuer is not trusted.');
        }

        return $issuer;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function audience(array $claims): ?string
    {
        $raw = $claims['aud'] ?? null;
        $audiences = [];
        if (is_string($raw) && $raw !== '') {
            $audiences[] = $raw;
        } elseif (is_array($raw)) {
            foreach ($raw as $item) {
                if (!is_string($item) || $item === '') {
                    throw new AuthenticationFailed('GEMVC token audience is malformed.');
                }
                $audiences[] = $item;
            }
        } elseif ($raw !== null) {
            throw new AuthenticationFailed('GEMVC token audience is malformed.');
        }
        if ($audiences === []) {
            if (!$this->profile->policy->allowMissingAudience) {
                throw new AuthenticationFailed('GEMVC token is missing an audience.');
            }

            return null;
        }
        $accepted = $this->profile->policy->acceptedAudiences;
        if ($accepted === []) {
            throw new AuthenticationFailed('GEMVC token audience cannot be authorized without accepted audiences.');
        }
        $matched = null;
        foreach ($audiences as $audience) {
            if (in_array($audience, $accepted, true)) {
                $matched = $audience;
                break;
            }
        }
        if ($matched === null) {
            throw new AuthenticationFailed('GEMVC token audience is not accepted.');
        }

        return $matched;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function requiredExpiresAt(array $claims): int
    {
        if (!isset($claims['exp']) || !is_numeric($claims['exp'])) {
            throw new AuthenticationFailed('GEMVC token expiration is missing.');
        }
        $expiresAt = (int) $claims['exp'];
        $now = $this->clock->now()->instant->getTimestamp();
        if ($expiresAt <= $now - $this->profile->policy->maxClockSkewSeconds) {
            throw new AuthenticationFailed('GEMVC token is expired.');
        }

        return $expiresAt;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function assertNotBefore(array $claims): void
    {
        if (!isset($claims['nbf'])) {
            return;
        }
        if (!is_numeric($claims['nbf'])) {
            throw new AuthenticationFailed('GEMVC token not-before is malformed.');
        }
        $now = $this->clock->now()->instant->getTimestamp();
        if ((int) $claims['nbf'] > $now + $this->profile->policy->maxClockSkewSeconds) {
            throw new AuthenticationFailed('GEMVC token is not yet valid.');
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function assertIssuedAt(array $claims): void
    {
        if (!isset($claims['iat'])) {
            return;
        }
        if (!is_numeric($claims['iat'])) {
            throw new AuthenticationFailed('GEMVC token issued-at is malformed.');
        }
        $now = $this->clock->now()->instant->getTimestamp();
        if ((int) $claims['iat'] > $now + $this->profile->policy->maxClockSkewSeconds) {
            throw new AuthenticationFailed('GEMVC token issued-at is in the future.');
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function assertPurpose(array $claims): void
    {
        $type = isset($claims['type']) && is_string($claims['type']) ? $claims['type'] : '';
        if ($type !== $this->profile->policy->requiredTokenPurpose) {
            throw new AuthenticationFailed('GEMVC token purpose is not accepted.');
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function requiredUserId(array $claims): string
    {
        if (!isset($claims['user_id']) || !is_numeric($claims['user_id']) || (int) $claims['user_id'] <= 0) {
            throw new AuthenticationFailed('GEMVC token subject is missing or malformed.');
        }

        return (string) (int) $claims['user_id'];
    }

    /**
     * @param array<string, mixed> $claims
     * @return list<string>
     */
    private function requiredRoles(array $claims): array
    {
        $raw = $claims['role'] ?? null;
        if (!is_string($raw) || trim($raw) === '') {
            throw new AuthenticationFailed('GEMVC token roles are missing.');
        }
        $roles = [];
        foreach (explode(',', $raw) as $role) {
            $trimmed = trim($role);
            if ($trimmed === '' || $trimmed === '*') {
                throw new AuthenticationFailed('GEMVC token roles are malformed.');
            }
            if (!in_array($trimmed, $roles, true)) {
                $roles[] = $trimmed;
            }
        }

        return $roles;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function optionalPositiveInt(array $claims, string $name): ?int
    {
        if (!array_key_exists($name, $claims)) {
            return null;
        }
        $value = $claims[$name];
        if ($value === null) {
            return null;
        }
        if (!is_numeric($value) || (int) $value <= 0) {
            throw new AuthenticationFailed('GEMVC token ' . $name . ' is malformed.');
        }

        return (int) $value;
    }
}
