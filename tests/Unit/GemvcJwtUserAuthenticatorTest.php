<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc\Tests\Unit;

use Gemvc\Http\Auth\Hs256TokenVerifier;
use Gemvc\Http\Auth\Rs256TokenVerifier;
use Gemvc\Http\Request;
use Gemvc\Mesh\Auth\Gemvc\GemvcJwtAuthenticationProfile;
use Gemvc\Mesh\Auth\Gemvc\GemvcJwtUserAuthenticator;
use Gemvc\Mesh\Auth\Gemvc\GemvcTenantMapping;
use Gemvc\Mesh\Auth\Gemvc\Tests\Support\JwtFactory;
use Gemvc\Mesh\Contracts\Delegation\UserAuthenticationPolicy;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\UserAuthenticator;
use PHPUnit\Framework\TestCase;

final class GemvcJwtUserAuthenticatorTest extends TestCase
{
    public function testImplementsUserAuthenticator(): void
    {
        self::assertInstanceOf(UserAuthenticator::class, $this->strict());
    }

    public function testValidGemvcAccessTokenIsRejectedWithoutAudienceUnderStrictPolicy(): void
    {
        $token = JwtFactory::gemvcAccess();
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testNativeGemvcAccessTokenWithConfiguredAudienceSatisfiesStrictPolicy(): void
    {
        $token = JwtFactory::gemvcAccessWithAudience();
        $session = $this->strict()->authenticateUser($this->bearer($token));
        self::assertSame('42', $session->user->userId);
        self::assertSame(JwtFactory::AUDIENCE, $session->user->audience);
        self::assertSame(['clerk'], $session->user->roles);
    }

    public function testValidAccessTokenWithAudienceBecomesVerifiedUser(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE]);
        $user = $this->strict()->authenticate($this->bearer($token));
        self::assertSame('42', $user->userId);
        self::assertSame(JwtFactory::ISSUER, $user->issuer);
        self::assertSame(['clerk'], $user->roles);
        self::assertSame(JwtFactory::AUDIENCE, $user->audience);
    }

    public function testLegacyProfileAcceptsGemvcMintedAccessToken(): void
    {
        $token = JwtFactory::gemvcAccess();
        $session = $this->legacy()->authenticateUser($this->bearer($token));
        self::assertSame('42', $session->user->userId);
        self::assertNull($session->user->audience);
        self::assertGreaterThan(time(), $session->sourceExpiresAt);
        self::assertNull($session->tenant);
    }

    public function testLegacyProfileIsNotSilent(): void
    {
        $policy = new UserAuthenticationPolicy([JwtFactory::ISSUER], [], true);
        $this->expectException(InvalidContractException::class);
        GemvcJwtAuthenticationProfile::legacyMissingAudience(
            $policy,
            new Hs256TokenVerifier(JwtFactory::SECRET),
            false,
        );
    }

    public function testInvalidSignatureIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE], 'wrong-secret-not-the-test-key-32b!');
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testUnexpectedSigningAlgorithmIsRejected(): void
    {
        $rsa = JwtFactory::rsaPair();
        $token = JwtFactory::encodeRs256($rsa['private']);
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testAlgorithmConfusionHs256AsRs256IsRejected(): void
    {
        $rsa = JwtFactory::rsaPair();
        $hs = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE], $rsa['public']);
        $authenticator = new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::strict(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE]),
            new Rs256TokenVerifier($rsa['public']),
        ));
        $this->expectException(AuthenticationFailed::class);
        $authenticator->authenticate($this->bearer($hs));
    }

    public function testUntrustedIssuerIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'iss' => 'https://evil.example']);
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testWrongAudienceIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => 'mesh://other']);
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testExpiredTokenIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'exp' => time() - 120, 'iat' => time() - 180]);
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testRefreshTokenPresentedAsAccessTokenIsRejected(): void
    {
        $token = JwtFactory::gemvcRefresh();
        $this->expectException(AuthenticationFailed::class);
        $this->legacy()->authenticate($this->bearer($token));
    }

    public function testMissingUserSubjectIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'user_id' => 0]);
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testMalformedUserSubjectIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'user_id' => 'not-a-user']);
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer($token));
    }

    public function testModifiedRoleClaimsBreakTheSignature(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE]);
        $parts = explode('.', $token);
        $payload = json_decode($this->b64url($parts[1]), true, 8, JSON_THROW_ON_ERROR);
        self::assertIsArray($payload);
        $payload['role'] = 'admin';
        $parts[1] = rtrim(strtr(base64_encode(json_encode($payload, JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate($this->bearer(implode('.', $parts)));
    }

    public function testUnauthorizedTenantMappingIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'company_id' => 99]);
        $authenticator = new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::strict(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE]),
            new Hs256TokenVerifier(JwtFactory::SECRET),
            GemvcTenantMapping::fromCompanyId([7 => 'acme']),
        ));
        $this->expectException(AuthenticationFailed::class);
        $authenticator->authenticate($this->bearer($token));
    }

    public function testAmbiguousTenantMappingIsRejected(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'company_id' => null, 'branch_id' => 3]);
        $authenticator = new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::strict(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE]),
            new Hs256TokenVerifier(JwtFactory::SECRET),
            GemvcTenantMapping::fromCompanyId([7 => 'acme']),
        ));
        $this->expectException(AuthenticationFailed::class);
        $authenticator->authenticate($this->bearer($token));
    }

    public function testExplicitCompanyTenantMapping(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'company_id' => 7]);
        $authenticator = new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::strict(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE]),
            new Hs256TokenVerifier(JwtFactory::SECRET),
            GemvcTenantMapping::fromCompanyId([7 => 'acme']),
        ));
        $session = $authenticator->authenticateUser($this->bearer($token));
        self::assertSame('acme', $session->tenant);
    }

    public function testCompanyIdIsNotAMeshTenantWithoutMapping(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'company_id' => 7]);
        $session = $this->strict()->authenticateUser($this->bearer($token));
        self::assertNull($session->tenant);
    }

    public function testRawUserHeaderInjectionIsRejected(): void
    {
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticate(new UnverifiedMaterial('X-User-Id', '42'));
    }

    public function testRequestExtractorRejectsMissingBearer(): void
    {
        $request = new Request();
        $request->authorizationHeader = '42';
        $this->expectException(AuthenticationFailed::class);
        $this->strict()->authenticateRequest($request);
    }

    public function testRequestExtractorAcceptsBearerHeader(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE]);
        $request = new Request();
        $request->authorizationHeader = 'Bearer ' . $token;
        $session = $this->strict()->authenticateRequest($request);
        self::assertSame('42', $session->user->userId);
    }

    public function testRejectedTokensDoNotProduceVerifiedUsers(): void
    {
        $failures = 0;
        $cases = [
            JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE], 'other-secret-value-32bytes-long!'),
            JwtFactory::encodeHs256(['aud' => 'mesh://other']),
            JwtFactory::encodeHs256(['iss' => 'https://evil.example', 'aud' => JwtFactory::AUDIENCE]),
            JwtFactory::gemvcAccess(),
            JwtFactory::gemvcRefresh(),
        ];
        foreach ($cases as $token) {
            try {
                $this->strict()->authenticate($this->bearer($token));
            } catch (AuthenticationFailed) {
                $failures++;
            }
        }
        self::assertSame(count($cases), $failures);
    }

    public function testCommaSeparatedRolesStayRolesNotPermissions(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'role' => 'clerk, reviewer']);
        $user = $this->strict()->authenticate($this->bearer($token));
        self::assertSame(['clerk', 'reviewer'], $user->roles);
        self::assertNotContains('admin', $user->roles);
    }

    public function testLegacyPresentAudienceStillMustMatch(): void
    {
        $token = JwtFactory::encodeHs256(['aud' => 'mesh://other']);
        $this->expectException(AuthenticationFailed::class);
        $this->legacy()->authenticate($this->bearer($token));
    }

    private function strict(): GemvcJwtUserAuthenticator
    {
        return new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::strict(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE]),
            new Hs256TokenVerifier(JwtFactory::SECRET),
        ));
    }

    private function legacy(): GemvcJwtUserAuthenticator
    {
        return new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::legacyMissingAudience(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE], true),
            new Hs256TokenVerifier(JwtFactory::SECRET),
            true,
        ));
    }

    private function bearer(string $token): UnverifiedMaterial
    {
        return new UnverifiedMaterial('Bearer', $token);
    }

    private function b64url(string $segment): string
    {
        $b64 = strtr($segment, '-_', '+/');
        $pad = strlen($b64) % 4;
        if ($pad > 0) {
            $b64 .= str_repeat('=', 4 - $pad);
        }
        $json = base64_decode($b64, true);
        self::assertIsString($json);

        return $json;
    }
}
