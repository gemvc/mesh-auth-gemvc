# gemvc/mesh-auth-gemvc

Optional adapter from existing GEMVC JWT authentication to Mesh `UserAuthenticator` / `VerifiedUserContext`.

It is not a new authentication system, Aggregator, OIDC provider, or login service.

Requires `gemvc/library` `^5.22.5`. Recommended configuration: set `TOKEN_AUDIENCE` and use the **strict** profile. The explicit legacy missing-audience profile remains for tokens minted without `aud`.

See [docs/AUTH.md](docs/AUTH.md).
