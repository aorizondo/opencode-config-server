# Operations

## Deploying

```bash
cp .env.example .env
python -m opencode_config_server.secret >> .env     # OCS_SESSION_SECRET
$EDITOR .env                                        # OCS_BASE_URL must be https
cp config/users.json.example config/users.json
docker compose up -d
curl -fsS https://cfg.corp/health | jq
```

`/health` is the deployment self-check. `status: "degraded"` lists exactly what
is wrong — a missing user database, an unparseable corporate document, an
ephemeral signing secret — without revealing any of it to an attacker.

TLS terminates in front of the container; the app speaks plain HTTP on
`127.0.0.1:8000`. The server refuses to start with `OCS_ENV=production` unless
`OCS_BASE_URL` is `https://` and `OCS_SESSION_SECRET` is set.

## The admin panel

`/admin` is a web panel over the same files this document describes. It is
mounted only when `OCS_ADMIN_TOKEN` is set:

```bash
python -m opencode_config_server.secret --admin >> .env   # OCS_ADMIN_TOKEN
sudo chown -R 1000:1000 config                            # the container's user
docker compose -f docker-compose.yml -f docker-compose.admin.yml up -d
```

The override remounts `config/` read-write; the default compose file keeps it
read-only, which is still the right choice when the panel is off. Without write
access the panel opens in read-only mode and says which file it cannot change.

Sign in with the token. The browser gets a session cookie that lasts
`OCS_ADMIN_SESSION_HOURS` (8 by default, 1–24); scripts send the token as
`Authorization: Bearer …` to the same JSON API under `/admin/api/`.

| Section | Notes |
| --- | --- |
| Configuration | Forms for model and defaults, agents, commands, MCP servers, permissions and policies, plugins. Saving from a form rewrites `opencode.jsonc` as plain JSON, so its comments go (the panel asks first); the **Advanced** tab edits the file as text and keeps them. **Check & preview** shows the document exactly as employees receive it. |
| Users | A generated API key is shown once; only its digest is stored and the panel identifies keys by a short fingerprint. **Register an existing key** instead to reuse one issued elsewhere — typically the employee's Bifrost virtual key, so the same key opens Bifrost and this server (see [SECURITY.md](SECURITY.md#bifrost-virtual-keys)). A key can belong to one account only. **Sign out everywhere** bumps `version`. Unknown fields in `users.json` are preserved. A `users.json` that does not parse is never overwritten: fix it by hand first. |
| Skills | Only small text files with a published extension can be created or edited; other files in a skill folder are listed but never shown. Each save changes the skill's version, so employees re-download it. |
| Installer | Refused if `bash -n` reports a syntax error. |

**Every save** is validated, written atomically (temp file + rename), refused
with "changed since it was loaded" when the file changed after the editor opened
it, and the replaced version goes to `config/.history/` — the last 30 per file,
restorable from each section's **History** button. Old versions of `users.json`
can be restored but are never displayed, since they hold password hashes.

Every change is logged as `admin <action> from <ip>`. There is one shared admin
token, so the log tells you what changed and from where, not who: put the panel
behind your SSO proxy if you need per-person attribution.

## Accounts

`config/users.json`:

```json
{
  "users": [
    { "name": "ana.ruiz", "password": "pbkdf2_sha256$600000$…$…", "version": 1 },
    { "name": "ci-runner", "api_keys": ["sha256:…"], "version": 1 }
  ]
}
```

| Task | How |
| --- | --- |
| Add a password account | `python -m opencode_config_server.passwd ana.ruiz`, paste the hash |
| Add an API key | `python -m opencode_config_server.passwd --api-key`, paste the digest, hand the key over once |
| Revoke one employee's tokens | bump their `version` |
| Suspend an account | `"disabled": true` |
| Remove an account | delete the entry |

All of these take effect on the **next request** — no restart. A revoked or
deleted account loses access to the configuration and to the skill feed
immediately; the employee's next login gets a fresh token.

Plaintext in the `password` field is rejected, loudly: the server answers `503`
and logs the offending user rather than authenticating anyone.

No `users.json` at all is a valid state: a fresh server (the first user added
in the admin panel creates it), or a company that signs in only with Bifrost
virtual keys, which work without it. Passwords and local API keys then get a
`503` rather than a `401`, so a file that went missing by accident never reads
as "wrong password" to every employee.

A broken `users.json` keeps the last good snapshot in memory and logs an error,
so a typo during an edit does not lock the company out. If there is no usable
snapshot at all, `/auth/token` answers `503` — never `401`, which would send
employees chasing their own passwords.

## Sign-in with Google, GitHub or OIDC

An optional extra way to sign in on the browser page, next to passwords and keys.
It adds **no accounts**: an employee can use it only once their identity at the
provider is linked to an account in `users.json`. Trust model and details in
[SECURITY.md](SECURITY.md#sign-in-with-google-github-or-oidc). `OCS_BASE_URL` must be
the public https origin, since the provider redirects the browser back to it.

A provider is offered only when all of its variables are set; a half-set one stays
off and the log says so at startup.

| Provider | Variables | Redirect URI to register |
| --- | --- | --- |
| Google | `OCS_GOOGLE_CLIENT_ID`, `OCS_GOOGLE_CLIENT_SECRET` | `${OCS_BASE_URL}/login/oauth/google/callback` |
| GitHub | `OCS_GITHUB_CLIENT_ID`, `OCS_GITHUB_CLIENT_SECRET` | `${OCS_BASE_URL}/login/oauth/github/callback` |
| Any OIDC issuer | `OCS_OIDC_ISSUER`, `OCS_OIDC_CLIENT_ID`, `OCS_OIDC_CLIENT_SECRET`; optional `OCS_OIDC_LABEL` (button text, default `SSO`), `OCS_OIDC_SCOPES` (default `openid email profile`) | `${OCS_BASE_URL}/login/oauth/oidc/callback` |

Restart the server after changing them (they are read at startup; `users.json`
links are not).

Optional hardening, per provider:

| Variable | Effect |
| --- | --- |
| `OCS_GOOGLE_HOSTED_DOMAIN=example.com` | only Google Workspace accounts of that domain: sent as `hd=` and required in the id_token's `hd` claim (plain Gmail accounts have none and are refused) |
| `OCS_GOOGLE_EMAIL_LINKING`, `OCS_GITHUB_EMAIL_LINKING`, `OCS_OIDC_EMAIL_LINKING` (default `true`) | `false`: that provider only matches `<provider>:<subject>` identities, never an email. **Recommended** once your accounts are linked by subject: GitHub never re-checks an address it once verified, and some OIDC issuers set `email_verified` loosely. With GitHub off, the `user:email` scope is no longer requested |
| `OCS_OAUTH_START_ATTEMPTS` (default `60`) | how many provider sign-ins one client IP may start per `OCS_RATE_LIMIT_WINDOW`; separate from the failed-login budget |

What the employee sees: they press the provider's button on the login page (the
buttons only work from that page, not from a pasted link), sign in at the
provider, and land on a page asking "Approve the OpenCode sign-in as … for code
ABCD-EFGH?" They must press **Approve** within two minutes, and only if the code
matches the one `opencode auth login` printed. Why: see
[SECURITY.md](SECURITY.md#sign-in-with-google-github-or-oidc).

**Behind a reverse proxy** set `OCS_TRUST_PROXY=true` so per-IP limits see real
client addresses. The server reads `X-Forwarded-For` **from the right**:
`OCS_TRUSTED_PROXY_HOPS` (default `1`) is how many proxies of yours append to
it — `1` for Easypanel/Traefik directly in front, `2` for a CDN in front of that.
The left-most entry is client-controlled and is never used. If `OCS_BASE_URL` has
a path (`https://host/opencode`), cookies are scoped under it too.

The server also keeps the query string of `/login/oauth/…` out of uvicorn's
access log; strip it from your proxy's log as well.

### Google

1. In the [Google Cloud console](https://console.cloud.google.com/) pick or create
   a project, then **APIs & Services → OAuth consent screen**. Choose **Internal**
   if you use Google Workspace (only your domain can sign in), otherwise
   **External**.
2. **Credentials → Create credentials → OAuth client ID**, type **Web application**.
3. Under **Authorized redirect URIs** add
   `https://<your host>/login/oauth/google/callback`. Nothing under JavaScript
   origins.
4. Copy the client ID and secret into `OCS_GOOGLE_CLIENT_ID` and
   `OCS_GOOGLE_CLIENT_SECRET`.

### GitHub

1. **Settings → Developer settings → OAuth Apps → New OAuth App** (for an
   organization: the organization's settings instead of your own).
2. **Authorization callback URL**:
   `https://<your host>/login/oauth/github/callback`. Homepage URL: your base URL.
3. Generate a client secret. Put the IDs in `OCS_GITHUB_CLIENT_ID` and
   `OCS_GITHUB_CLIENT_SECRET`.

The app asks for `read:user user:email`: the numeric id and the *verified*
addresses. Members of an organization that restricts third-party OAuth apps need
an owner to approve the app first.

### Generic OIDC (Keycloak, Entra ID, Okta, Authentik, …)

1. Create a **confidential** client using the authorization-code flow, with the
   redirect URI `https://<your host>/login/oauth/oidc/callback`. The server sends
   PKCE; it needs `openid` and (to link by email) `email` scopes.
2. Set `OCS_OIDC_ISSUER` to the issuer URL exactly as the provider publishes it:
   `<issuer>/.well-known/openid-configuration` must exist, and its `issuer` field
   must equal what you set (watch trailing slashes). In production it must be
   https.
3. Set `OCS_OIDC_CLIENT_ID` / `OCS_OIDC_CLIENT_SECRET`, and `OCS_OIDC_LABEL` if
   the button should say something other than "SSO".

### Linking identities

The admin panel's **Users** page does this without editing the file. The card
*Sign-in with Google, GitHub or SSO* shows each provider's status (enabled,
incomplete or not configured) and the callback URL to register there. **Manage**
on an account → *Identity providers* lists its identities, links new ones and
unlinks them. The server validates each value and refuses one that another account
already has (409, naming that account), then writes `users.json` under its lock.
The JSON API has the same: `GET /admin/api/oauth` (status and callback URLs, never
secrets) and `PATCH /admin/api/users/{name}` with `identities`, the complete list
for that account (`[]` unlinks all).

Or add `identities` to the account in `users.json` by hand:

```json
{
  "users": [
    {
      "name": "ana.ruiz",
      "identities": [
        "google:112233445566778899001",
        "github:583231",
        "oidc:email:ana.ruiz@your-company.example"
      ]
    }
  ]
}
```

| Form | Matches | Where to find it |
| --- | --- | --- |
| `<provider>:<subject>` | the provider's stable user id: `sub` for Google and OIDC, the numeric id for GitHub | the employee's "not linked" page shows it; GitHub: `curl https://api.github.com/users/<login>` → `id` |
| `<provider>:email:<address>` | a verified email address, compared lowercase | their company address |

`<provider>` is `google`, `github` or `oidc`. The easiest way to link someone is
to have them try the button: the page they land on prints the identity strings to
send you. Prefer the subject form; an email can be re-assigned at the provider.
An identity belongs to one account, and a malformed or duplicated one makes the
whole file invalid until fixed (the last good snapshot keeps serving, see
above). Accounts do not need a password or key to sign in this way.

| Symptom | Cause |
| --- | --- |
| No buttons on the login page | the provider's variables are not all set (see the startup log), or the server was not restarted |
| "Cannot reach … right now" | discovery or the provider is unreachable from the server, or the issuer does not match its discovery document |
| "did not start in this browser" | the employee opened the provider's link in another browser, or cookies are blocked |
| "can only start from the login page" | the provider link was opened directly (pasted, or from another site) instead of pressing the button on the login page, or cookies are blocked |
| "This approval is unknown, has expired or was already used" | they took longer than two minutes to press **Approve**, pressed it twice, or the server restarted: run the login again |
| "not in the … domain" | `OCS_GOOGLE_HOSTED_DOMAIN` is set and the Google account belongs to another domain (or is a Gmail account) |
| "not linked" | add the identity shown on the page to the account in `users.json` |
| "unexpected issuer", "different client" | wrong `OCS_OIDC_ISSUER` or client ID for that provider |
| redirect_uri_mismatch at the provider | the registered redirect URI differs from `${OCS_BASE_URL}/login/oauth/<provider>/callback` |

## The corporate configuration

`config/opencode.jsonc` is JSON with comments and trailing commas, like the
harness's own config files. Two placeholders are resolved server side:

| Placeholder | Becomes |
| --- | --- |
| `{server_url}` | `OCS_BASE_URL` |
| `{session_token}` | `{env:OPENCODE_CORP_SESSION}`, filled in on the employee's machine |

`{env:NAME}` and `{file:path}` are passed through untouched for the harness to
resolve locally.

Remember the priority rules from [PROTOCOL.md](PROTOCOL.md#4-priority-local-always-wins):
scalar keys like `model` are all-or-nothing, while `agents`, `commands`,
`permissions`, `mcp.servers`, `skills` and `plugins` merge. Set a corporate
`model` and any employee who has their own `model` ignores yours entirely —
usually what you want, occasionally a surprise.

Changes reach running sessions within 10 minutes. Nothing to restart, nothing to
re-login.

## Publishing a skill

```
config/skills/<name>/SKILL.md          required (or <name>.md)
config/skills/<name>/references/*.md   optional, any depth
```

`SKILL.md` needs YAML frontmatter with `name` and `description`; the description
is what makes the harness load it, so describe *when* to use it, not just what
it is.

Published suffixes: `.md .txt .json .yaml .yml .toml .csv .py .sh .js .ts`, up
to 2 MB each. Anything else in the directory — a `.key`, a `.png`, a dotfile —
stays private.

Versions come from a content hash, so an edit invalidates the employee's cache
automatically. A skill directory without an entry file is skipped rather than
served broken.

Verify what clients will see:

```bash
TOKEN=$(curl -fsS -X POST -H "X-Api-Key: $KEY" https://cfg.corp/auth/token | jq -r .token)
curl -fsS "https://cfg.corp/skills/$TOKEN/index.json" | jq
```

## The bootstrap installer

`config/bootstrap/install.sh` runs once per employee, on login, for things that
must exist as local binaries. The shipped version installs `hindsight`.

Windows machines run `config/bootstrap/install.ps1` instead (Windows PowerShell
5.1, `$args[0]` is the server URL), served at `/bootstrap/install.ps1`. The
admin panel edits both, one tab each; `install.ps1` is checked with PowerShell's
own parser when `pwsh` is installed on the server. A machine only ever runs the
one for its platform, so keep the two equivalent.

Three rules, enforced by tests:

- **Idempotent.** It runs again on every fresh login; the version stamp in
  `~/.local/state/opencode-corp/bootstrap.version` short-circuits it.
- **Never fatal.** It runs without `set -e`, and the login survives a failed
  step with a warning. An employee must never lose their session to a broken
  installer.
- **Bump `VERSION`** when you change the steps, or clients that already ran it
  will skip the new ones.

Its stdout is already redirected to stderr by the caller, so it can print
freely; the session token travels on a separate descriptor and cannot be
corrupted by it.

Set `OCS_BOOTSTRAP_ENABLED=false` to stop serving it entirely.

## Rotating the signing secret

Rotating `OCS_SESSION_SECRET` invalidates **every** issued token at once. Each
employee's next config refresh fails with a logged warning and they must run
`opencode auth login` again. Do it on compromise, not on a schedule.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `opencode auth login` fails with "Failed to load wellknown manifest" | `/.well-known/opencode` unreachable, or behind auth — it must be public |
| "No authentication method found at …" | the manifest has no `auth` block |
| Login fails with "Authentication command returned no credential" | the login script printed nothing on stdout; check its stderr in the TUI |
| "the login code expired before it was approved" | nobody signed in at the printed address in time; raise `OCS_DEVICE_TTL` (max 540 s) if employees need longer |
| The browser does not open | the OpenCode server has no `DISPLAY`/`WAYLAND_DISPLAY` (a headless service); the address is printed, open it by hand |
| "Bifrost virtual keys are not accepted by this server" | `OCS_BIFROST_URL` is not set |
| "cannot validate the virtual key right now (Bifrost unavailable)" (`503`) | `OCS_BIFROST_URL` unreachable, or Bifrost answered something other than 200/401/403 |
| Windows login fails with exit code 9 | `/login.ps1` changed between fetching the manifest and the script (a deploy in between); run the login again |
| Windows login: "powershell" not found | the machine has no Windows PowerShell 5.1 on `PATH`; it ships with Windows 10/11 |
| The panel says a file is read-only | `config/` is mounted `:ro`, or not owned by uid 1000 inside the container; use `docker-compose.admin.yml` and `chown` |
| "changed since it was loaded" when saving in the panel | another admin, or a hand edit, saved the file after you opened it; reload and redo the change |
| `/admin` answers 404 | `OCS_ADMIN_TOKEN` is not set |
| A CI login waits for a browser instead of using its credential | the credential variables are not in the OpenCode server's environment; use `opencode auth login --standalone` |
| Login succeeds but no corporate settings appear | the token is rejected by `/config/opencode.json`; check `OCS_SESSION_ENV` matches the `{env:…}` in the document |
| Skills never update | the index is served without `version`, or the employee's cache under `~/.cache/opencode/skills` predates it |
| Everything works for one employee and not another | the other employee has the same keys set locally — local wins, by design |

Server logs record the subject of every issued token, every rejection and every
served document. They never record a token, a password or a hash.

## Operational limits

- The rate limiter is per process and in memory. Behind more than one replica,
  or for a real lockout policy, do it at the edge.
- The admin panel serialises writes per process. Two replicas editing the same
  file are still caught by the ETag check, but run the panel on one replica.
- Pending browser logins are in memory too. A restart, or a second replica
  answering the poll, costs the employee a retry of `opencode auth login`; run
  one replica, or pin `/auth/device*` and `/login*` to one.
- `OCS_TRUST_PROXY=true` makes the limiter believe `X-Forwarded-For`, counted
  from the right (`OCS_TRUSTED_PROXY_HOPS`, default 1). Enable it only when the
  server is reachable solely through proxies that append to that header,
  otherwise any client can pick its own bucket.
