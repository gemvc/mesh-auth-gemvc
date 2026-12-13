<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;

/**
 * Result of a successful GEMVC JWT authentication.
 *
 * {@see VerifiedUserContext} is the shared Mesh contract. Source expiry and mapped tenant are
 * adapter facts needed to issue a delegation without copying the bearer token.
 */
final readonly class GemvcAuthenticatedUser
{
    public function __construct(
        public VerifiedUserContext $user,
        public int $sourceExpiresAt,
        public ?string $tenant,
    ) {
        if ($sourceExpiresAt < 1) {
            throw new InvalidContractException('Source user authorization expiry cannot be established.');
        }
    }
}
