# Security model

## What this protects

The corporate configuration document, the skill feed and the bootstrap
installer, all behind static credentials. Everything an authenticated employee
can read, every authenticated employee can read: there is one configuration for
the whole company.

## What is public

Also `/windows/.well-known/opencode` and `/login.ps1`: the Windows manifest and
the PowerShell login script it downloads. The manifest pins the script's
SHA-256, so a script that does not match is never run.

`/.well-known/opencode`, `/health`, the sign-in page `/login`, and the start of
a browser login, `POST /auth/device`. With a provider enabled, also
`/login/oauth/<provider>` and its `/callback`; see
[Sign-in with Google, GitHub or OIDC](#sign-in-with-google-github-or-oidc).

The manifest has to be public — the harness fetches it with no credentials
(`wellknown.ts:60`), because it is what explains how to authenticate. It
contains the login script and the config URL, and no secret. Treat the script as
published: it is, to anyone who can reach the server.

`/health` reports counts and problem descriptions, never names, hashes or
tokens.

`POST /auth/device` hands out a pair of codes that are worth nothing until
someone approves the user code with valid credentials. The number of pending
logins is capped (1000) and each expires after `OCS_DEVICE_TTL`.

### The browser login

- The **device code** (256 bits) only ever travels between the login command and
  the server; it is what redeems the token, exactly once. The **user code**
  (8 characters from a 27-letter alphabet, ~38 bits) is only good for approving,
  and approving is rate limited like `/auth/token`: a wrong code counts as a
  failed attempt.
- `/login` is a single self-contained page: no external resources, a per-request
  CSP nonce (`default-src 'none'`, `connect-src 'self'`, `frame-ancestors
  'none'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and the
  `code` parameter is escaped. Credentials go in a JSON body to
  `/login/approve`, never in a URL.
- The page tells the employee to continue only if they just ran
  `opencode auth login` and the codes match. That is the defence against the
  classic device-flow phish — an attacker starting a login and sending someone
  else the link — and it is a human check, as in every RFC 8628 deployment.
  Sign-in with an identity provider has no such typed-code step on the way, so it
  gets two explicit defences of its own, below.

### Sign-in with Google, GitHub or OIDC

Optional (`OCS_GOOGLE_*`, `OCS_GITHUB_*`, `OCS_OIDC_*`, see
[OPERATIONS.md](OPERATIONS.md#sign-in-with-google-github-or-oidc)). The provider
only proves **who is at the browser**; it never creates an account and never
issues a session. The verified identity is looked up in `users.json`, and only an
identity listed in an enabled account's `identities` can approve a device code —
and then only after the employee presses **Approve** on a page showing the code.
The session token is the one `/auth/device/token` always issued. Anyone with a
Google or GitHub account can reach the sign-in; what they get is a page saying
their identity is not linked.

**Threat: approving somebody else's device code.** The attacker runs
`opencode auth login` on their machine, getting a device code, and gets the
victim to open a link that carries it. A provider sign-in is exactly what a
victim who is already signed in at Google or GitHub can complete in one click, or
none: the provider bounces them straight back. If that approved the code, the
attacker's `opencode` would receive the **victim's** session token. Two
independent defences, either of which stops it:

1. **A sign-in can only be started from our own login page.** `/login` gives the
   browser a random `HttpOnly`, `SameSite=Strict` cookie (`Secure` in production)
   and writes the same value into the provider buttons. `GET /login/oauth/<provider>`
   needs both — the cookie and the matching `login` value in the query, compared
   in constant time — and refuses a request whose `Sec-Fetch-Site` is present and
   not `same-origin`. A link on another site carries no cookie (Strict), cannot
   know the value, and is flagged cross-site by the browser. A client that sends
   no `Sec-Fetch-Site` (curl, very old browsers) is judged by the cookie alone.
2. **Returning from the provider never approves.** The callback ends on a page —
   "Approve the OpenCode sign-in as `<account>` for code `ABCD-EFGH`? Only continue
   if your terminal shows this same code." — whose button POSTs a second token:
   single use, tied to a `Strict` cookie of the same browser, valid for two minutes
   and never past the device code's own expiry. Only that POST calls
   `DeviceFlow.approve`, after re-checking that the code is still pending and the
   account still exists and is enabled. The page's CSP allows `form-action 'self'`
   and nothing else; every value on it is escaped; a cross-site POST is refused.
   This is the same human check the typed code gives `/login`: it works even if
   defence 1 is bypassed, for instance by a victim who is lured onto the real
   login page.

**Trust model.** The IdP is trusted to say who the person is, and nothing else.
Linking is done by IT in `users.json`, so adding a provider does not widen who
may sign in. Compromise of an IdP account is compromise of the linked company
account, as with any SSO: link only providers you trust to authenticate
well, and turn on MFA there.

**Linking.** An identity is `<provider>:<subject>` (OIDC `sub`, GitHub's numeric
id: stable, never reused) or `<provider>:email:<address>` (lowercased).

- An email matches only when the provider says it is verified: OIDC
  `email_verified` is exactly `true`, or an address GitHub lists with
  `verified: true`. An unverified address is not an identity and is not even
  shown on the "not linked" page.
- **Verified is only as good as the provider's word.** GitHub verifies an address
  once and never re-checks it, so an address that has since changed hands can
  still read as verified; some OIDC issuers set `email_verified` loosely or let
  users edit their address. Link by subject (`<provider>:<subject>`) wherever you
  can, and set `OCS_GOOGLE_EMAIL_LINKING`, `OCS_GITHUB_EMAIL_LINKING` or
  `OCS_OIDC_EMAIL_LINKING` to `false` to make that provider ignore emails
  altogether: only its subject identity can then match (and GitHub is no longer
  asked for the `user:email` scope).
- **Google Workspace.** `OCS_GOOGLE_HOSTED_DOMAIN=example.com` sends `hd=` so
  Google's chooser offers that domain, and requires the id_token's `hd` claim to
  equal it; the hint alone is a UI nicety anyone can edit out, the claim check is
  the enforcement. Accounts of other domains, and plain Gmail accounts (no `hd`),
  are refused before any link is looked up.
- A subject match wins over an email match, even when the email is linked to
  another account. Prefer subjects: an email can be re-assigned to someone else
  at the provider (a departed employee's address given to a new hire), a subject
  cannot.
- An identity can belong to one account only; a `users.json` that links one
  twice, or malformed, is rejected as a whole (the previous snapshot keeps
  serving). A disabled account cannot sign in this way either.
- The "not linked" page shows the identity strings of the person in front of the
  browser, so they can send them to IT. It never lists accounts.

**The id_token is not signature-checked, on purpose.** For the code flow the
token comes straight from the token endpoint, in answer to a request this server
made over TLS and authenticated with the client secret. OIDC Core 3.1.3.7
item 6 lets the client rely on TLS instead of the signature, which is why no JWT
or JWKS code is needed. Its claims are still checked: `iss` equals the issuer
(whose discovery document must name that same issuer), `aud` contains the client
id (and `azp` equals it when there are several audiences), `exp` is in the
future, `iat` is plausible, and `nonce` is this sign-in's. This is only sound
because the token is never taken from the browser: the callback accepts nothing
but an authorization `code`. Outbound requests have timeouts, never follow
redirects, and the issuer must be https in production.

**State, PKCE, nonce, cookie.** Each sign-in gets a random `state` (256 bits), a
PKCE verifier (S256) and an OIDC `nonce`, kept in memory, single use, and gone
when the device code would have expired (10 minutes at most). The `state` also
travels in an `HttpOnly`, `SameSite=Lax` cookie scoped to
`/login/oauth/<provider>/callback`, `Secure` in production; the callback needs
both to match, so a link sent to somebody else's browser (login CSRF, or an
attacker's `code` fed to a victim) does not complete. The state is spent on the
first callback, valid or not. The result pages carry `Referrer-Policy: no-referrer` and a nonce'd CSP, and
show only the provider's error code, never its free text. Cookie paths include
the path of `OCS_BASE_URL`, so a deployment under a sub-path works.

**Rate limits.** Failed callbacks, failed confirmations and failed credentials
share the per-IP failure budget (`OCS_RATE_LIMIT_ATTEMPTS`). *Starting* a
sign-in has a separate, larger budget (`OCS_OAUTH_START_ATTEMPTS`, 60 per
window): each start costs an outbound request, but it is not a credential
guess, and it never resets the failure counters nor spends them. See
[the client address](#the-client-address-behind-a-proxy) for what "per IP" means.

Client secrets, authorization codes, state values, access tokens and id_tokens are
never logged or shown. The callback's `?code=&state=` and the start's `?login=`
would otherwise land in uvicorn's access log: that logger is filtered so the
query string of any `/login/oauth/` path is written as `?<redacted>`. Reverse
proxies keep their own access logs; strip the query string of `/login/oauth/`
there too. The client secrets live in the server environment, like
`OCS_SESSION_SECRET`.

### The client address behind a proxy

Per-IP rate limits key on the client address. Without `OCS_TRUST_PROXY` that is
the TCP peer. With it, the address comes from `X-Forwarded-For`, where **every
proxy appends the address it saw on the right**: whatever stands further left was
supplied by the client and can be forged freely. So the server counts from the
right: the entry `OCS_TRUSTED_PROXY_HOPS` places from the end (default `1`: the
single proxy in front, e.g. Traefik; set `2` behind a CDN plus a proxy). A header
with fewer entries than that did not pass through the proxies you trust, and the
TCP peer is used instead. Only set `OCS_TRUST_PROXY` when the server cannot be
reached except through those proxies, each of which appends the peer address
it saw to `X-Forwarded-For` (Traefik, nginx's `$proxy_add_x_forwarded_for` and
most CDNs do).

**What stays the same.** Revocation is unchanged: disable the account or bump its
`version`. Removing an `identity` stops new sign-ins, not sessions already
issued.

## Credentials

| Artefact | At rest | In transit |
| --- | --- | --- |
| Password | PBKDF2-HMAC-SHA256, 600 000 iterations, 16-byte salt | HTTP Basic over TLS |
| API key | SHA-256 digest | `X-Api-Key` over TLS |
| Session token | not stored — stateless HMAC-SHA256 | `Authorization: Bearer`, and a URL path segment for skills |
| Bifrost virtual key | not stored here — checked against Bifrost on each sign-in | JSON body to `/login/approve`, or `X-Api-Key`; forwarded to Bifrost as `x-bf-vk` |
| Google / GitHub / OIDC identity | only the link, as `identities` in `users.json` (no tokens kept) | the browser talks to the provider; this server talks to it over TLS with the client secret |

Password and API key comparisons use `hmac.compare_digest`. An unknown username
is verified against a dummy hash so it costs the same as a wrong password, and
both return the identical message — there is no account-existence oracle.

### The session token in a URL path

Skill downloads carry no headers, so the token appears in the path. The
consequences are real and bounded:

- It will appear in reverse-proxy access logs. Strip or redact the path for
  `/skills/`, or accept that your logs hold valid credentials.
- It cannot be in a query string instead: the harness drops those when resolving
  the index URL.
- A leaked token reads the configuration and the skills. It cannot write
  anything, cannot escalate, and dies when you bump that user's `version`.

If this is unacceptable, set `OCS_SKILLS_ENABLED=false` and distribute standards
through the bootstrap installer instead.

### Revocation

The harness has no refresh mechanism for a command-issued credential
(`config.ts:148` accepts only `type: "key"`), so tokens are long-lived — 90 days
by default. Revocation is therefore server side and checked on **every** request:

1. signature and expiry (`SessionTokens.verify`)
2. the account still exists
3. the account is not disabled
4. the token's `ver` matches the user's current `version`

Bump `version` to kill one user's tokens; rotate `OCS_SESSION_SECRET` to kill
everyone's.

### Variables

`config/variables.json` (0600) holds the values the server fills into
`{env:NAME}` — typically provider API keys — in clear, like `users.json` holds
password hashes. Each value is sent only to the employee it belongs to, or to
everyone for shared ones. Secret values are write-only in the panel, history
versions of the file are restorable but not viewable, and the log names the
variable, never the value. Values cannot contain `{env:…}` or `{file:…}`.
An employee's own environment always wins: the login reports which of these
names they define themselves (names only), and the server leaves those to their
machine; "machine" variables never overwrite or remove a value the employee set.
Details in [VARIABLES.md](VARIABLES.md#security).

### Bifrost virtual keys

With `OCS_BIFROST_URL` set, a key starting with `sk-bf-` is checked with
Bifrost's self-service `GET /api/governance/virtual-keys/quota` (no admin
credential involved; the key is the credential). It is accepted only on `200`
**and** `"is_active": true` — Bifrost also answers `200` for a key that has been
switched off. `401` (unknown) and `403` (expired) are rejections; anything else,
or Bifrost being unreachable, is a `503`, not a bad credential.

The session belongs to `vk:<virtual key name>`. Those names cannot be created in
`users.json`, so a Bifrost key can never pose as a local account.

**A virtual key registered to an account** (pasted in the admin panel, or its
digest added to `api_keys` by hand) signs in as that account instead: the
session is revocable from `users.json` like any other, and lasts
`OCS_TOKEN_TTL_DAYS`. When `OCS_BIFROST_URL` is set, Bifrost must still report
the key active as well, so switching it off in Bifrost stops the next sign-in;
without it, the key is just an API key. A disabled account is refused whatever
Bifrost says.

Reusing a key from another service ties the two together: whoever obtains it
gets both. Only its unsalted SHA-256 is stored here, which is why pasted keys
need at least 20 characters — a real virtual key has 42.

There is no `users.json` entry to revoke, which is the trade-off: **disabling a
virtual key in Bifrost stops new sign-ins, not sessions already issued.** Those
live until `OCS_VK_TOKEN_TTL_DAYS` (7 by default), which is why they are short.
Unsetting `OCS_BIFROST_URL` invalidates all of them at once; rotating
`OCS_SESSION_SECRET` does too, along with everyone else's. The key itself keeps
being enforced by Bifrost for inference, so what lingers is read access to the
corporate configuration.

## The admin panel

Mounted only when `OCS_ADMIN_TOKEN` is set; otherwise `/admin` does not exist.
Treat the token like the `config/` directory it unlocks: it can change what runs
on every employee's machine (plugins, the installer).

- **One shared token**, compared in constant time and rate limited like the
  employee logins (`OCS_RATE_LIMIT_*`, bucket per client). Production refuses to
  start with a token shorter than 32 characters.
- **Browser sessions** are an HMAC-signed expiry in a cookie that is `HttpOnly`,
  `SameSite=Strict`, `Path=/admin`, and `Secure` whenever the base URL is https.
  The signing key is derived from `OCS_SESSION_SECRET` *and* the admin token, so
  rotating either ends every panel session. The cookie never contains the token.
- **CSRF**: requests riding on the cookie must also send `X-OCS-Admin: 1`.
  Another origin cannot add that header without a CORS preflight, and this
  server answers none.
- **The page** is static HTML with an external script and stylesheet under
  `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self';
  frame-ancestors 'none'`, plus `X-Frame-Options: DENY`, `no-store` and
  `nosniff`. The script builds the DOM with `textContent` only — a test fails if
  `innerHTML` ever appears.
- **Secrets stay out of the browser**: password hashes and API key digests are
  never returned; a new API key is shown exactly once. Old versions of
  `users.json` in the history can be restored but not read. The history
  directory is `0700` and its files `0600`.
- **Session tokens of employees do not open the panel**, and the panel does not
  appear in `/openapi.json`.
- **Audit**: every change is logged as `admin <action> from <ip>`.

What the panel does not give you is per-person accountability: there is one
token. If several people administer the server, put `/admin` behind your SSO
proxy and keep the token as the second factor.

## The server is trusted by every client

An employee who logs in grants this server the ability to set their agents,
permissions, MCP servers, providers and plugin list. That is the point, and it is
also the blast radius. Specifically:

- **A `{file:…}` reference in the configuration is read from the employee's
  disk** by the harness. Combined with an `mcp` header or a provider `baseURL`,
  that is an exfiltration path. `configdoc.py` refuses to serve a document
  mentioning `~/.ssh`, `~/.aws`, `~/.gnupg` or `/etc/shadow`, but that is a
  tripwire against accidents, not a sandbox. Review changes to
  `config/opencode.jsonc` like you review code.
- **`plugins[]` entries execute in the harness process.** An npm spec served
  from here runs on every employee machine. Pin versions.
- **`bootstrap/install.sh` runs arbitrary shell** on first login. Same review
  bar as any deployment script.

Write access to `config/` is equivalent to code execution on every employee's
machine. Protect it accordingly: review, and no shared credentials to the host.

## Employees can opt out

Because the corporate document is the lowest-priority source, an employee can
override any scalar key and can drop the corporate plugin with
`"plugins": ["-<package>"]`. This is inherent to "never overwrite local
settings" — the two cannot both be true. If a setting must be mandatory, enforce
it outside OpenCode: MDM, a managed image, or CI checks.

## Hardening checklist

- [ ] `OCS_ENV=production`, `OCS_BASE_URL` on https, TLS terminated in front
- [ ] `OCS_SESSION_SECRET` from `python -m opencode_config_server.secret`, held
      in a secret store and not in the image
- [ ] `config/users.json` outside the image (`OCS_USERS_FILE`) or mounted
      read-only, `0600`
- [ ] `config/` mounted read-only — unless the admin panel is enabled, which
      needs it writable (`docker-compose.admin.yml`)
- [ ] `OCS_ADMIN_TOKEN` unset, or 32+ characters from
      `python -m opencode_config_server.secret --admin` and kept in a secret
      store; `/admin` reachable only from your network or behind SSO
- [ ] container as non-root, `cap_drop: ALL`, `read_only: true`
- [ ] access logs for `/skills/` redacted
- [ ] `OCS_TRUST_PROXY` true only behind a proxy that sets `X-Forwarded-For`
- [ ] rate limiting or lockout at the edge if you run more than one replica
- [ ] employees told to keep `~/.config/opencode-corp/credentials` at `0600`
      (the login script refuses to read it otherwise)

## Reporting

Security issues in this server go to the platform team, not to a public issue
tracker.
