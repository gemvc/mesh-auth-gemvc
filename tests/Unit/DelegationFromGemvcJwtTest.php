<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc\Tests\Unit;

use Gemvc\Http\Auth\Hs256TokenVerifier;
use Gemvc\Mesh\Auth\Gemvc\GemvcJwtAuthenticationProfile;
use Gemvc\Mesh\Auth\Gemvc\GemvcJwtUserAuthenticator;
use Gemvc\Mesh\Auth\Gemvc\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Auth\Gemvc\Tests\Support\AllowEnrollment;
use Gemvc\Mesh\Auth\Gemvc\Tests\Support\FixedClock;
use Gemvc\Mesh\Auth\Gemvc\Tests\Support\JwtFactory;
use Gemvc\Mesh\Contracts\Delegation\DelegationAuthorityPolicy;
use Gemvc\Mesh\Contracts\Delegation\DelegationBinding;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\GrantId;
use Gemvc\Mesh\Contracts\Delegation\RolePermissionMap;
use Gemvc\Mesh\Contracts\Delegation\TenantRestriction;
use Gemvc\Mesh\Contracts\Delegation\UserAuthenticationPolicy;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\EnrollmentResult;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationIssuer;
use Gemvc\Mesh\Identity\Enrollment\InMemoryChallengeStore;
use Gemvc\Mesh\Identity\Enrollment\InMemoryMembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use PHPUnit\Framework\TestCase;

final class DelegationFromGemvcJwtTest extends TestCase
{
    public function testAuthenticatedJwtIssuesDelegationWithoutCopyingTheBearer(): void
    {
        $harness = $this->harness();
        $token = JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE, 'exp' => time() + 12]);
        $session = $harness['auth']->authenticateUser(new UnverifiedMaterial('Bearer', $token));
        $material = $harness['issuer']->issue(
            $harness['grant'],
            $session->user,
            $harness['actor'],
            new RolePermissionMap(['clerk' => ['order.create']]),
            'sales',
            'Sales',
            'createOrder',
            DelegationBinding::profileW($this->httpFields()),
            60,
            $session->sourceExpiresAt,
            null,
            ['order.create'],
        );
        self::assertStringNotContainsString($token, $material->material);
        $claims = json_decode(Base64Url::decode(explode('.', $material->material)[1]), true, 8, JSON_THROW_ON_ERROR);
        self::assertIsArray($claims);
        self::assertSame('42', $claims['sub']);
        self::assertLessThanOrEqual($session->sourceExpiresAt, $claims['exp']);
        self::assertSame($session->sourceExpiresAt, $claims['sue']);
    }

    public function testUnauthorizedPermissionExpansionIsRejected(): void
    {
        $harness = $this->harness();
        $session = $harness['auth']->authenticateUser(new UnverifiedMaterial(
            'Bearer',
            JwtFactory::encodeHs256(['aud' => JwtFactory::AUDIENCE]),
        ));
        $this->expectException(AuthorizationDenied::class);
        $harness['issuer']->issue(
            $harness['grant'],
            $session->user,
            $harness['actor'],
            new RolePermissionMap(['clerk' => ['order.create', 'order.cancel']]),
            'sales',
            'Sales',
            'createOrder',
            DelegationBinding::profileW($this->httpFields()),
            60,
            $session->sourceExpiresAt,
            null,
            ['order.create', 'order.cancel'],
        );
    }

    /**
     * @return array{
     *     auth: GemvcJwtUserAuthenticator,
     *     issuer: Rs256UserDelegationIssuer,
     *     grant: DelegatorGrant,
     *     actor: VerifiedWorkloadContext
     * }
     */
    private function harness(): array
    {
        $network = new NetworkId('net-1');
        $authority = RsaKeyPair::generate();
        $node = RsaKeyPair::generate();
        $issuerId = MemberKeyId::fromPublicPem($authority->publicPem());
        $anchor = Rs256TrustAnchors::create($issuerId, $authority->publicPem());
        $clock = new FixedClock(UtcTimestamp::parse(gmdate('Y-m-d\TH:i:s\Z')));
        $directory = new InMemoryMembershipDirectory($anchor);
        $enrollment = new Rs256Enrollment(
            $authority->privateKey(),
            $anchor,
            new AllowEnrollment(),
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 600),
            $directory,
            new AbsentRevocation(),
            $clock,
            3600,
        );
        $service = new ServiceId('aggregator');
        $instance = new InstanceId('agg-01');
        $keyId = MemberKeyId::fromPublicPem($node->publicPem());
        $challenge = $enrollment->issueChallenge($network, $service, $instance, $keyId);
        $enrolled = $enrollment->enroll(
            new EnrollmentRequest($network, $service, $instance, $keyId, new PublicMaterial($node->publicPem()), $challenge),
            (new Rs256Signer($keyId, $node->privateKey()))->sign($challenge, $keyId),
        );
        $auth = new GemvcJwtUserAuthenticator(GemvcJwtAuthenticationProfile::strict(
            new UserAuthenticationPolicy([JwtFactory::ISSUER], [JwtFactory::AUDIENCE]),
            new Hs256TokenVerifier(JwtFactory::SECRET),
        ));

        return [
            'auth' => $auth,
            'issuer' => new Rs256UserDelegationIssuer(
                $node->privateKey(),
                $node->publicPem(),
                $directory,
                $clock,
                new DelegationAuthorityPolicy(),
            ),
            'grant' => $this->grant($enrolled, $issuerId->value, $network),
            'actor' => new VerifiedWorkloadContext(
                $enrolled->credential->networkId,
                $enrolled->credential->serviceId,
                $enrolled->credential->instanceId,
                $enrolled->credential->credentialId,
            ),
        ];
    }

    private function grant(EnrollmentResult $enrolled, string $issuerKey, NetworkId $network): DelegatorGrant
    {
        $now = UtcTimestamp::parse(gmdate('Y-m-d\TH:i:s\Z'));
        $later = UtcTimestamp::parse(gmdate('Y-m-d\TH:i:s\Z', time() + 3600));

        return new DelegatorGrant(
            new GrantId('agg-01-delegator-2026'),
            1,
            $network,
            $enrolled->credential->credentialId,
            $enrolled->credential->serviceId,
            $enrolled->credential->instanceId,
            $enrolled->credential->publicKeyId,
            new \Gemvc\Mesh\Contracts\Identity\KeyId($issuerKey),
            [JwtFactory::ISSUER],
            ['order.create'],
            ['sales'],
            ['Sales.createOrder'],
            TenantRestriction::none(),
            60,
            0,
            $now,
            $later,
        );
    }

    /**
     * @return list<string>
     */
    private function httpFields(): array
    {
        return [
            'POST',
            'sales',
            '/api/Sales/createOrder',
            '0',
            str_repeat('a', 64),
            'application/json',
            '',
            '',
        ];
    }
}
