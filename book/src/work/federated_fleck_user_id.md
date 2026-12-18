# `fleck_user_id` minting for new federated users (fork extension)

The Fleck CMS and chat backends require a `fleck_user_id` root claim on the
verified ID token. The `fleck` scope emits it from the admin-only custom user
attribute `fleck_user_id`. Without a value, a new Google user cannot use Fleck.

With `federated_users.mint_fleck_user_id = true` (env
`FEDERATED_USER_MINT_FLECK_USER_ID`, default `false`), `User::create_federated`
generates a v4 UUID and writes `user_attr_values(user_id, 'fleck_user_id', <uuid>)`
in the same database transaction as the `users` insert.

- Only a newly created federated user is affected: the first upstream login of
  a subject on a provider with `auto_onboarding`. Local user creation,
  registration, prelinked users ([provider prelink](provider_prelink.md)),
  link-cookie linking and the email `auto_link` branch never mint.
- An email that already belongs to an unlinked account is still rejected with
  `Forbidden`; no user and no value are created.
- A value is never overwritten. The insert has no `ON CONFLICT`, so a
  `(user_id, key)` duplicate fails the whole transaction.
- Concurrent first logins of the same subject are arbitrated by the existing
  unique `(auth_provider_id, federation_uid)` key: exactly one user and one
  value commit, and the losing transactions leave nothing behind.
- Fail closed: if the value cannot be written, the user row is rolled back, the
  callback returns an error and no authorization code is issued.

## Required order

1. Create the user attribute config `fleck_user_id` (admin only, not user
   editable) and map it into the `fleck` scope.
2. Only then enable `mint_fleck_user_id`.

If the flag is on and the attribute config is missing, every new federated
login fails with `500` and the message
``The `fleck_user_id` user attribute config is missing``; the log names the missing
config. Existing users keep logging in normally.

With the flag off, behaviour is exactly upstream.
