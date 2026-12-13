<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc;

use Gemvc\Http\JWTToken;
use Gemvc\Http\Request;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;

/**
 * Reads a Bearer token using {@see JWTToken::extractToken()}.
 *
 * Application identity headers are never treated as credentials.
 */
final class GemvcBearerExtractor
{
    public const SCHEME = 'Bearer';

    public static function fromRequest(Request $request): UnverifiedMaterial
    {
        $jwt = new JWTToken();
        if (!$jwt->extractToken($request)) {
            throw new AuthenticationFailed('Bearer access token is missing.');
        }
        $header = $request->authorizationHeader;
        if (!is_string($header) || preg_match('/Bearer\s+(\S+)/i', $header, $matches) !== 1) {
            throw new AuthenticationFailed('Bearer access token is missing.');
        }

        return new UnverifiedMaterial(self::SCHEME, $matches[1]);
    }
}
