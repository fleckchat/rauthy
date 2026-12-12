# Administrative provider prelink (fork extension)

`PUT /auth/v1/users/{id}/provider_binding` binds an existing user to an
existing provider's immutable upstream subject before that user's first login.
This is administrative import functionality, not proof of control of an
upstream account. Operators must obtain subjects from a verified migration
source; an email address is never a matching key or evidence of account control.

```json
{
  "provider_id": "registered-provider-id",
  "issuer": "https://accounts.google.com",
  "subject": "verified-immutable-upstream-subject"
}
```

Permissions: both `Users:update` and `AuthProviders:update`, or a qualifying
administrator session (including enforced MFA). Delegated self-service linking
is not accepted. The provider must be enabled, its configured issuer must match
exactly, and email `auto_link` must be disabled. This does not independently
attest that a provider registration really belongs to Google.

The target must exist, be enabled and unexpired. Empty/control-containing,
whitespace-padded and overlength subjects are rejected, without normalization.
No email field is accepted. Same tuple/same target returns 204 idempotently;
another existing target binding or another owner of the tuple is rejected.
The conditional update and existing database unique constraint arbitrate races;
there is no schema change and no email-based reassignment. User caches are
invalidated following a successful write. Audit output excludes upstream
subjects, email addresses, secrets and request bodies.

This endpoint does not merge Fleck accounts, move ownership, modify custom
attributes or delete users. `fleck_user_id` remains an independently
admin-controlled canonical mapping. Partner JWT assertions can resolve that
mapping while Google uses the one provider binding; no second upstream binding
is required for that path.

Production Google verification, production imports/cutover, complete reference
migration and rollback readiness are separate gates. Synthetic provider tests
must not be described as real Google account verification.
