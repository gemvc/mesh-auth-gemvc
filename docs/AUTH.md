# GEMVC JWT → Mesh user authentication

Unpublished adapter `gemvc/mesh-auth-gemvc`. It is not a login service, user store, refresh-token issuer, or Aggregator.

## Reused APIs

| Piece | Source |
|---|---|
| `JWTToken` minting (`createAccessToken`, `createRefreshToken`, `createAsymmetricAccessToken`) | `gemvc/library` 5.22.4 |
| `TokenVerifierInterface`, `Hs256TokenVerifier`, `Rs256TokenVerifier`, `TokenVerifierFactory` | `gemvc/library` |
| `Request` / `JWTToken::extractToken()` | `gemvc/library` |
| `UserAuthenticator`, `UnverifiedMaterial`, `VerifiedUserContext`, `UserAuthenticationPolicy`, `RolePermissionMap`, `UserDelegationIssuer` | `gemvc/mesh-contracts` 0.4.1 |
| `Rs256UserDelegationIssuer`, `InstantClock` | `gemvc/mesh-identity` 0.1.3 |

This package does not depend on mesh-http, mesh-registry, mesh-sync, or mesh-aggregator. Mesh identity and contracts do not depend on this package or on `gemvc/library`.

## Issuer and audience

Default posture is **strict**:

- Signature and algorithm come from an injected `TokenVerifierInterface` (algorithm is pinned on the key; the token header cannot select it).
- `iss` must be in `UserAuthenticationPolicy::$acceptedIssuers`.
- `aud` must be present and in `UserAuthenticationPolicy::$acceptedAudiences`.
- `type` must equal `requiredTokenPurpose` (default `access`).
- `exp` is required. `nbf` and `iat` are enforced when present. Clock skew is `maxClockSkewSeconds`.
- `user_id` must be a positive integer (Mesh user id is its decimal text).
- `role` is comma-separated GEMVC roles. Roles are not permissions. `RolePermissionMap` is applied later by `UserDelegationIssuer`.

`JWTToken::verify()` is **not** sufficient by itself: library 5.22.4 does not check `aud` or token `type`.

## Legacy missing-audience profile

Library 5.22.4 `JWTToken::buildPayloadArray()` does not mint `aud`. Tokens produced by `createAccessToken()` without `TOKEN_AUDIENCE` fail the strict profile.

Library **5.22.5** (unpublished) adds optional `TOKEN_AUDIENCE`. When that env is set, native `createAccessToken()` includes `aud` and the **strict** Mesh profile is the recommended configuration.

`GemvcJwtAuthenticationProfile::legacyMissingAudience(..., authorizeLegacyMissingAudience: true)` is the only way to accept those tokens. It requires:

1. Explicit `true` at the call site (no default).
2. `UserAuthenticationPolicy` with `allowMissingAudience: true`.
3. Dedicated `TokenVerifierInterface` (dedicated HMAC secret or RS256 public key).
4. Dedicated accepted issuer list.
5. `requiredTokenPurpose = access` (refresh and login tokens are rejected).
6. Operator-controlled deployment isolation.

If a legacy token **does** carry `aud`, that audience must still match `acceptedAudiences`. An empty audience list cannot authorize a present `aud`. **Issuer validation is not audience validation.**

No library change is required to ship this adapter. A future optional `aud` on `JWTToken` minting would allow the strict profile for native GEMVC tokens; that enhancement is not in this candidate.

## Tenants

`company_id` and `branch_id` stay GEMVC org claims. `GemvcTenantMapping::none()` leaves Mesh tenant unset. `fromCompanyId` / `fromBranchId` require an explicit allow-list. Unmapped or missing configured claims fail closed. Destination resource authorization remains on the grant and `RolePermissionMap`.

## Delegation

```
GEMVC JWT → GemvcJwtUserAuthenticator → VerifiedUserContext + source exp
         → DelegatorGrant + Rs256UserDelegationIssuer → Profile D
```

The original Bearer token is not copied into Mesh headers.
