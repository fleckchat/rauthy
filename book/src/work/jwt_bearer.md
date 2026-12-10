# JWT Bearer Grant (RFC 7523)

The `urn:ietf:params:oauth:grant-type:jwt-bearer` grant lets a client exchange a **JWT
assertion**, signed by an issuer you have configured as trusted, for a Rauthy token set for the
user that assertion names. There is no browser, no redirect and no user interaction.

That makes it a powerful grant: a trusted issuer can say "this is user X" and Rauthy will
believe it. Everything about it is therefore an explicit allowlist, and every default is the
closed one.

> [!CAUTION]
>
> Configuring a trusted issuer means trusting it to assert **who a user is**, not merely to call
> an endpoint. An issuer that can mint arbitrary `sub` values can obtain a token for any user
> inside its allowlist. Only configure issuers you control or fully trust, and keep the
> `allowed_clients` and `allowed_scopes` lists as narrow as the use case allows.

## When to use it

- A backend service that already holds a trusted, signed statement about a user and must act as
  that user against Rauthy-protected APIs, without a redirect.
- A migration, where another system still owns the user identifiers and signs assertions about
  them while it is being retired.

If what you have is an *existing Rauthy token* rather than a foreign assertion, you want
[Token Exchange (RFC 8693)](token_exchange.md) instead.

## Enabling it

Two independent things must be configured, and both are deny-by-default:

1. The **client** must have the grant in its `flows_enabled`. It must be a non-dynamic,
   confidential client and it authenticates normally, with `client_secret_post` or
   `client_secret_basic`.
2. A **trusted issuer** must exist, and it must list that client in `allowed_clients`.

### Trusted issuer configuration

`POST /auth/v1/jwt_bearer_issuers` (admin or an API key with `Clients` / `create`):

```json
{
  "issuer": "https://idp.example.com/",
  "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
  "allowed_algs": ["RS256", "EdDSA"],
  "allowed_clients": ["my-bff"],
  "allowed_scopes": ["openid", "email", "profile"],
  "subject_mode": "user_id",
  "require_jti": true,
  "max_lifetime": 300,
  "leeway": 60
}
```

| Field               | Meaning                                                                               |
|---------------------|---------------------------------------------------------------------------------------|
| `issuer`            | The exact `iss` an assertion must carry. Compared byte for byte, never by prefix.      |
| `jwks_uri`          | Remote JWKS. Preferred, because issuer-side key rotation then needs no Rauthy change.  |
| `jwks`              | A statically pinned JWKS as JSON, for an issuer Rauthy cannot reach.                   |
| `allowed_algs`      | Asymmetric only, see below. A symmetric alg is refused at configuration time.          |
| `allowed_clients`   | Client ids that may present assertions from this issuer. Must not be empty.            |
| `allowed_scopes`    | The ceiling on what an assertion may buy. Must not be empty.                           |
| `subject_mode`      | How `sub` becomes a user: `user_id`, `attribute`, or `email`.                           |
| `subject_attribute` | The custom user attribute matched in `attribute` mode.                                 |
| `allow_any_subject` | Accept an assertion whose subject resolves to no user. Dangerous, default `false`.     |
| `require_jti`       | Require `jti` and enforce single use. Default `true`.                                  |
| `max_lifetime`      | Maximum `exp - iat` in seconds. Default `300`.                                         |
| `leeway`            | Clock skew allowance in seconds. Default `60`.                                         |

Only asymmetric algorithms are accepted, by design: with a shared secret, "the issuer asserted
this" could not be distinguished from "someone holding our own secret asserted this".

The accepted values are exactly the asymmetric algorithms Rauthy's own JWK layer can verify:

| `allowed_algs` value                | Notes                                                       |
|-------------------------------------|-------------------------------------------------------------|
| `RS256`, `RS384`, `RS512`           | RSA, the most widely available choice at other issuers.     |
| `EdDSA`, `Ed25519`                  | The same algorithm under both JOSE names (`Ed25519` is the RFC 9864 registration). Allowlisting one accepts the other. |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | FIPS 204 / RFC 9964, as elsewhere in Rauthy.              |

> [!NOTE]
>
> **There is no `ES256`** (or any other NIST-curve ECDSA algorithm). Rauthy does not implement
> those curves anywhere in its JWK handling, so an `ES256` issuer is rejected when you configure
> it rather than failing later with a confusing signature error. If your issuer can only sign
> `ES256`, this grant cannot verify it today.

### Subject modes

- **`user_id`** — `sub` is the Rauthy user id. The simplest and tightest option.
- **`attribute`** — `sub` is matched against a
  [custom user attribute](custom_scopes_attributes.md). This is the migration case: the issuer
  keeps using the identifier it already owns. An ambiguous match (two users carrying the same
  value) is refused rather than resolved.
- **`email`** — `sub` is matched against the user's email.

> [!WARNING]
>
> `email` mode trusts the issuer with your entire user base: an issuer able to assert an
> arbitrary address can claim any account whose address it guesses. Prefer `user_id` or
> `attribute`.

## The assertion

A minimal, valid assertion:

```json
{
  "iss": "https://idp.example.com/",
  "sub": "<the user, per subject_mode>",
  "aud": "https://rauthy.example.com/auth/v1/",
  "iat": 1735689600,
  "exp": 1735689900,
  "jti": "a-unique-id"
}
```

Rauthy validates, in this order and all of it:

1. The client authenticates, is confidential, non-dynamic and has the grant enabled.
2. `iss` matches a configured, enabled issuer exactly, and that issuer lists this client.
3. The header `alg` is in the issuer's allowlist — checked **before** any key is fetched, which
   is what stops `none` and algorithm confusion.
4. The signature verifies against the issuer's JWKS (`kid` selects the key).
5. `aud` names this Rauthy: its issuer URL (with or without the trailing slash) or its token
   endpoint. A missing `aud` is a rejection.
6. `exp` is present and in the future; `nbf` and `iat` are not in the future, within `leeway`.
7. `exp - iat` does not exceed `max_lifetime`.
8. `jti` is present, when `require_jti` is on.
9. `sub` is present, and resolves to a user who exists, is enabled, is not expired, and passes
   the client's group restrictions.
10. The requested scopes are inside **both** the client's own scopes and the issuer's
    `allowed_scopes`. An issuer can never widen what a client may get.
11. Only then is the `jti` claimed as used. Single use is enforced atomically, so two concurrent
    presentations of the same assertion cannot both succeed — including across nodes of a
    Hiqlite cluster. Because this is the last step, a request rejected by any check above does
    **not** consume the assertion, and the client may retry with a corrected request.

## The request and the result

```
POST /auth/v1/oidc/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<signed JWT>
&scope=openid email
&client_id=my-bff
&client_secret=<secret>
```

The response is a normal Rauthy token set: an `access_token`, an `id_token`, and a
`refresh_token` when the client is configured for one. Custom scopes and attribute mappings —
including `claims_at_root` — behave exactly as in the authorization code flow, because the
assertion replaces the *login*, not the token shape.

> [!NOTE]
>
> The `id_token` is built for a user-bound grant regardless of whether `openid` was requested,
> which is the same behaviour as the authorization code and password grants in Rauthy. Only an
> `allow_any_subject` client-only token has no `id_token`, because it represents no user.

DPoP is supported and works as it does for the other grants.

## Replay protection and cleanup

Used `jti`s are stored until the assertion they belong to can no longer be accepted at all,
which is `exp` plus the configured `leeway`; after that the expiry check alone is enough. A
scheduler removes the expired records roughly every ten minutes, so the table only ever holds
the assertions of the last few minutes.

If you turn `require_jti` off, a captured assertion stays replayable for its whole lifetime —
keep `max_lifetime` very small if you must do that.
