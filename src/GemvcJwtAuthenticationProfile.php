<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc;

use Gemvc\Http\Auth\TokenVerifierInterface;
use Gemvc\Mesh\Contracts\Delegation\UserAuthenticationPolicy;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;

/**
 * Named verification posture for GEMVC JWT material.
 *
 * Strict: tokens must carry an `aud` claim listed in {@see UserAuthenticationPolicy::$acceptedAudiences}.
 * Legacy: GEMVC library 5.22.4 mints no `aud`. Missing audience is allowed only when this profile is
 * constructed with an explicit authorization flag, a dedicated verifier (dedicated secret or public key),
 * a dedicated issuer list, and an explicit token purpose. Issuer matching is not audience matching.
 */
final readonly class GemvcJwtAuthenticationProfile
{
    public const MODE_STRICT = 'strict';

    public const MODE_LEGACY_MISSING_AUDIENCE = 'legacy-missing-audience';

    private function __construct(
        public string $mode,
        public UserAuthenticationPolicy $policy,
        public TokenVerifierInterface $verifier,
        public GemvcTenantMapping $tenants,
    ) {
    }

    public static function strict(
        UserAuthenticationPolicy $policy,
        TokenVerifierInterface $verifier,
        ?GemvcTenantMapping $tenants = null,
    ): self {
        if ($policy->allowMissingAudience) {
            throw new InvalidContractException('Strict GEMVC JWT authentication cannot allow a missing audience.');
        }
        if ($policy->acceptedAudiences === []) {
            throw new InvalidContractException('Strict GEMVC JWT authentication requires accepted audiences.');
        }

        return new self(self::MODE_STRICT, $policy, $verifier, $tenants ?? GemvcTenantMapping::none());
    }

    /**
     * Reduced-assurance profile for GEMVC access tokens that omit `aud`.
     *
     * $authorizeLegacyMissingAudience must be passed as true at the call site. It cannot default on.
     * Deploy this profile only with a dedicated issuer, dedicated verification key, required purpose
     * `access`, and network isolation from other JWT consumers.
     */
    public static function legacyMissingAudience(
        UserAuthenticationPolicy $policy,
        TokenVerifierInterface $verifier,
        bool $authorizeLegacyMissingAudience,
        ?GemvcTenantMapping $tenants = null,
    ): self {
        if ($authorizeLegacyMissingAudience !== true) {
            throw new InvalidContractException('Legacy missing-audience GEMVC JWT authentication must be explicitly authorized.');
        }
        if (!$policy->allowMissingAudience) {
            throw new InvalidContractException('Legacy GEMVC JWT authentication requires UserAuthenticationPolicy.allowMissingAudience.');
        }
        if ($policy->requiredTokenPurpose !== 'access') {
            throw new InvalidContractException('Legacy GEMVC JWT authentication accepts only access tokens.');
        }

        return new self(
            self::MODE_LEGACY_MISSING_AUDIENCE,
            $policy,
            $verifier,
            $tenants ?? GemvcTenantMapping::none(),
        );
    }

    public function isLegacyMissingAudience(): bool
    {
        return $this->mode === self::MODE_LEGACY_MISSING_AUDIENCE;
    }
}
