"""Browser sign-in with an identity provider: Google, GitHub or any OIDC issuer.

This only answers "who is at the browser". It never creates an account and never
issues anything itself: the verified identity is looked up in `users.json`
(`identities`, see auth.py) and, if it belongs to an enabled account, the pending
device code is approved exactly as /login/approve would. The session token is
then issued by the unchanged /auth/device/token.

    login page --> GET /login/oauth/<provider>?code=<user_code>
                     state + PKCE verifier + nonce kept here, state also in a cookie
               --> 302 to the provider
    provider   --> GET /login/oauth/<provider>/callback?code&state
                     code -> token endpoint (client secret + PKCE verifier)
                     OIDC: id_token claims checked; GitHub: /user and /user/emails
                     identity -> users.json -> DeviceFlow.approve

State lives in memory like DeviceFlow: one process, one table, a restart only
costs the employee a retry.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from html import escape
from typing import Any, Callable

from .auth import IDENTITY_EMAIL_MARKER, AuthError, normalize_identity
from .settings import Settings

GOOGLE_ISSUER = "https://accounts.google.com"
#: Google documents that id_tokens may carry the issuer without the scheme.
GOOGLE_ISSUERS = (GOOGLE_ISSUER, "accounts.google.com")
GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_USER_URL = "https://api.github.com/user"
GITHUB_EMAILS_URL = "https://api.github.com/user/emails"
GITHUB_SCOPES = "read:user user:email"

#: Cookie carrying the state, scoped to the callback path of one provider.
STATE_COOKIE = "ocs_oauth_state"
#: Set by /login and echoed in the provider buttons' URLs: a sign-in can only be
#: started from our own login page, never by a link on another site.
LOGIN_COOKIE = "ocs_login_nonce"
#: Binds the confirmation form to the browser that received it.
CONFIRM_COOKIE = "ocs_oauth_confirm"
#: The employee has this long to press "Approve" after the provider returns.
CONFIRM_TTL_SECONDS = 120
DISCOVERY_TTL_SECONDS = 3600
#: iat may not be this far ahead of us, nor older than IAT_MAX_AGE_SECONDS: the
#: token was minted a moment ago, in the response to our own request.
IAT_SKEW_SECONDS = 300
IAT_MAX_AGE_SECONDS = 3600
HTTP_TIMEOUT_SECONDS = 10.0
_MAX_RESPONSE_BYTES = 1_000_000
_MAX_PENDING = 1000

#: Order of the buttons on the login page.
DISPLAY_ORDER = ("google", "github", "oidc")


class OAuthError(Exception):
    """A sign-in cannot proceed. The message is safe to show the employee: it
    never carries a code, token or secret."""


# ---------------------------------------------------------------- outbound HTTP


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect from a token or API endpoint is never legitimate here, and
    following one could replay the client secret somewhere else."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    form: dict[str, str] | None = None,
    timeout: float = HTTP_TIMEOUT_SECONDS,
) -> Any:
    """One request, JSON in the answer. Raises OAuthError, never leaking `url`
    paths, query strings or bodies (they can hold codes and tokens)."""
    host = urllib.parse.urlsplit(url).netloc
    sent = {"Accept": "application/json", "User-Agent": "opencode-config-server", **(headers or {})}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("ascii")
        sent["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(url, data=data, method=method, headers=sent)
    try:
        with _OPENER.open(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        raise OAuthError(f"{host} answered HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise OAuthError(f"cannot reach {host}") from error
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise OAuthError(f"{host} sent an oversized answer")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise OAuthError(f"{host} sent an answer that is not JSON") from error


# ------------------------------------------------------------------- state table


@dataclass(frozen=True)
class PendingAuth:
    provider: str
    #: Normalised user code of the device grant this sign-in will approve.
    user_code: str
    verifier: str
    nonce: str
    expires_at: float


@dataclass(frozen=True)
class Confirmation:
    """A verified, enabled account waiting for the employee's explicit approval.

    The provider callback never approves a device code by itself: it ends on a
    page that shows the code and asks. Only the POST of that page's form, in the
    same browser, approves (see `SECURITY.md`, device-code phishing).
    """

    #: Account the identity was linked to.
    user: str
    user_code: str
    provider: str
    #: Random value also held in a cookie: the form alone is not enough.
    binder: str
    expires_at: float


class AuthStates:
    """Server-side tables of sign-ins in flight (`PendingAuth`) and of pending
    confirmations (`Confirmation`). Single use, short lived."""

    def __init__(self, *, max_pending: int = _MAX_PENDING) -> None:
        self._max_pending = max_pending
        self._table: dict[str, Any] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._table)

    def _prune(self, now: float) -> None:
        for state, pending in list(self._table.items()):
            if pending.expires_at <= now:
                del self._table[state]

    def add(self, pending: PendingAuth | Confirmation, *, now: float) -> str:
        """Store `pending` and return its key: 256 random bits, URL safe."""
        with self._lock:
            self._prune(now)
            if len(self._table) >= self._max_pending:
                raise OAuthError("too many sign-ins in progress; retry in a minute")
            state = secrets.token_urlsafe(32)
            self._table[state] = pending
            return state

    def pop(self, state: str, *, now: float) -> Any:
        """Take an entry out of the table: the second call for it finds nothing."""
        with self._lock:
            pending = self._table.pop(state, None)
        if pending is None or pending.expires_at <= now:
            return None
        return pending


class RedactQuery(logging.Filter):
    """Keep query strings of `/login/oauth/` out of uvicorn's access log: the
    callback's `?code=&state=` are single-use secrets and do not belong there."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            path, separator, _ = args[2].partition("?")
            if separator and "/login/oauth/" in path:
                record.args = (*args[:2], f"{path}?<redacted>", *args[3:])
        return True


# ---------------------------------------------------------------------- identity


@dataclass(frozen=True)
class Identity:
    """What a provider vouched for. `emails` are verified ones only."""

    provider: str
    subject: str | None
    emails: tuple[str, ...] = ()

    def candidates(self) -> list[str]:
        """Identity strings as stored in users.json, best first: the stable
        subject, then the verified emails. Values that cannot be written as a
        valid identity are left out."""
        found: list[str] = []
        raw = []
        if self.subject and not self.subject.startswith(IDENTITY_EMAIL_MARKER):
            raw.append(f"{self.provider}:{self.subject}")
        raw.extend(f"{self.provider}:{IDENTITY_EMAIL_MARKER}{email}" for email in self.emails)
        for value in raw:
            try:
                canonical = normalize_identity(value)
            except AuthError:
                continue
            if canonical not in found:
                found.append(canonical)
        return found


# ------------------------------------------------------------------- id_token


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def decode_id_token(id_token: Any) -> dict[str, Any]:
    """The claims of a compact JWT. The signature is NOT looked at: see
    `check_claims` for why that is allowed here."""
    parts = id_token.split(".") if isinstance(id_token, str) else []
    if len(parts) != 3:
        raise OAuthError("the identity provider returned a malformed id_token")
    try:
        claims = json.loads(_b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError) as error:
        raise OAuthError("the identity provider returned a malformed id_token") from error
    if not isinstance(claims, dict):
        raise OAuthError("the identity provider returned a malformed id_token")
    return claims


def check_claims(
    claims: dict[str, Any],
    *,
    issuers: tuple[str, ...],
    client_id: str,
    nonce: str,
    now: float,
) -> None:
    """Validate the id_token claims (OIDC Core 3.1.3.7).

    The signature is deliberately not verified. The token comes straight from the
    token endpoint, in the response to a request we made over TLS and
    authenticated with our client secret, so TLS vouches for its origin; OIDC
    Core 3.1.3.7 item 6 lets the client rely on that instead of the signature.
    That is also why this module needs no JWT or JWKS code. It would NOT be safe
    for a token that arrived any other way (the browser, a redirect, a header).
    """
    if claims.get("iss") not in issuers:
        raise OAuthError("the id_token was issued by an unexpected issuer")
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience
    if not isinstance(audiences, list) or client_id not in audiences:
        raise OAuthError("the id_token was issued for a different client")
    if len(audiences) > 1 and claims.get("azp") != client_id:
        raise OAuthError("the id_token was issued for a different client")
    expires, issued = claims.get("exp"), claims.get("iat")
    if not isinstance(expires, (int, float)) or isinstance(expires, bool) or expires <= now:
        raise OAuthError("the id_token has expired")
    if (
        not isinstance(issued, (int, float))
        or isinstance(issued, bool)
        or issued > now + IAT_SKEW_SECONDS
        or issued < now - IAT_MAX_AGE_SECONDS
    ):
        raise OAuthError("the id_token has an implausible issue time; check the server's clock")
    received = claims.get("nonce")
    if not isinstance(received, str) or not secrets.compare_digest(received.encode(), nonce.encode()):
        raise OAuthError("the id_token does not belong to this sign-in")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise OAuthError("the id_token has no subject")


# --------------------------------------------------------------------- providers


@dataclass(frozen=True)
class Provider:
    name: str
    label: str
    client_id: str
    client_secret: str = ""
    #: "oidc" (Google and generic issuers) or "github" (plain OAuth2).
    kind: str = "oidc"
    issuer: str = ""
    scopes: str = ""
    issuers: tuple[str, ...] = ()
    #: Google Workspace domain the account must belong to (`hd` claim); "" = any.
    hosted_domain: str = ""
    #: When False only the stable subject identifies an account, never an email.
    email_linking: bool = True


Fetch = Callable[..., Any]


class OAuthLogin:
    """The enabled providers and the two halves of the redirect dance.

    `begin` and `complete` make outbound HTTP calls: run them in a worker thread.
    `fetch` is the one outbound seam (tests replace it).
    """

    def __init__(
        self,
        settings: Settings,
        *,
        fetch: Fetch = fetch_json,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._base_url = settings.base_url
        self._production = settings.production
        self.fetch = fetch
        self.clock = clock
        self.states = AuthStates()
        #: Approvals waiting for the employee's click (see `Confirmation`).
        self.confirmations = AuthStates()
        self._discovery: dict[str, tuple[float, dict[str, Any]]] = {}
        self._providers: dict[str, Provider] = {}
        if "google" in settings.oauth_providers:
            self._providers["google"] = Provider(
                name="google",
                label="Google",
                client_id=settings.google_client_id,
                client_secret=settings.google_client_secret,
                issuer=GOOGLE_ISSUER,
                scopes="openid email",
                issuers=GOOGLE_ISSUERS,
                hosted_domain=settings.google_hosted_domain.lower(),
                email_linking=settings.google_email_linking,
            )
        if "github" in settings.oauth_providers:
            self._providers["github"] = Provider(
                name="github",
                label="GitHub",
                client_id=settings.github_client_id,
                client_secret=settings.github_client_secret,
                kind="github",
                # The address list needs `user:email`: not asked for when unused.
                scopes=GITHUB_SCOPES if settings.github_email_linking else "read:user",
                email_linking=settings.github_email_linking,
            )
        if "oidc" in settings.oauth_providers:
            self._providers["oidc"] = Provider(
                name="oidc",
                label=settings.oidc_label,
                client_id=settings.oidc_client_id,
                client_secret=settings.oidc_client_secret,
                issuer=settings.oidc_issuer,
                scopes=settings.oidc_scopes,
                issuers=(settings.oidc_issuer,),
                email_linking=settings.oidc_email_linking,
            )

    @property
    def enabled(self) -> tuple[str, ...]:
        return tuple(name for name in DISPLAY_ORDER if name in self._providers)

    def label(self, provider: str) -> str:
        return self._providers[provider].label

    def redirect_uri(self, provider: str) -> str:
        return f"{self._base_url}/login/oauth/{provider}/callback"

    # -- OIDC discovery ------------------------------------------------------

    def _endpoints(self, provider: Provider) -> dict[str, Any]:
        """Authorization and token endpoints of an OIDC issuer, cached for an hour."""
        now = self.clock()
        cached = self._discovery.get(provider.issuer)
        if cached and cached[0] > now:
            return cached[1]
        url = f"{provider.issuer.rstrip('/')}/.well-known/openid-configuration"
        document = self.fetch("GET", url)
        if not isinstance(document, dict):
            raise OAuthError(f"{provider.label} returned an invalid discovery document")
        if document.get("issuer") != provider.issuer:
            # OIDC Discovery 4.3: the document must name the issuer it was fetched for.
            raise OAuthError(f"{provider.label} returned a discovery document for a different issuer")
        for key in ("authorization_endpoint", "token_endpoint"):
            endpoint = document.get(key)
            if not isinstance(endpoint, str) or not endpoint.startswith(("https://", "http://")):
                raise OAuthError(f"{provider.label}'s discovery document has no usable {key}")
            if self._production and not endpoint.startswith("https://"):
                raise OAuthError(f"{provider.label}'s {key} is not https")
        self._discovery[provider.issuer] = (now + DISCOVERY_TTL_SECONDS, document)
        return document

    # -- step 1: send the employee to the provider ----------------------------

    def begin(self, provider_name: str, user_code: str, expires_at: float) -> tuple[str, str]:
        """Register a sign-in and return `(state, authorize_url)`.

        The state outlives neither the device grant (`expires_at`) nor ten minutes.
        """
        provider = self._providers[provider_name]
        now = self.clock()
        if provider.kind == "github":
            authorize = GITHUB_AUTHORIZE_URL
        else:
            authorize = self._endpoints(provider)["authorization_endpoint"]
        pending = PendingAuth(
            provider=provider.name,
            user_code=user_code,
            verifier=secrets.token_urlsafe(48),
            nonce=secrets.token_urlsafe(24),
            expires_at=min(expires_at, now + 600),
        )
        state = self.states.add(pending, now=now)
        params = {
            "response_type": "code",
            "client_id": provider.client_id,
            "redirect_uri": self.redirect_uri(provider.name),
            "scope": provider.scopes,
            "state": state,
            "code_challenge": _pkce_challenge(pending.verifier),
            "code_challenge_method": "S256",
        }
        if provider.kind == "github":
            params["allow_signup"] = "false"
        else:
            params["nonce"] = pending.nonce
            if provider.hosted_domain:
                # Only a hint for Google's account chooser; `_oidc_identity` enforces it.
                params["hd"] = provider.hosted_domain
        separator = "&" if "?" in authorize else "?"
        return state, f"{authorize}{separator}{urllib.parse.urlencode(params)}"

    # -- step 2: turn the code into a verified identity -----------------------

    def claim(self, state: str) -> PendingAuth | None:
        """The sign-in `state` belongs to, once; None if unknown, used or expired."""
        return self.states.pop(state, now=self.clock())

    def complete(self, pending: PendingAuth, code: str) -> Identity:
        provider = self._providers[pending.provider]
        if provider.kind == "github":
            return self._github_identity(provider, pending, code)
        return self._oidc_identity(provider, pending, code)

    def _token_request(
        self, provider: Provider, pending: PendingAuth, code: str, endpoint: str, *, basic: bool = False
    ) -> dict[str, Any]:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri(provider.name),
            "code_verifier": pending.verifier,
        }
        headers: dict[str, str] = {}
        if basic:
            # RFC 6749 2.3.1: both halves are form-urlencoded before Base64.
            identifier = urllib.parse.quote(provider.client_id, safe="")
            secret = urllib.parse.quote(provider.client_secret, safe="")
            pair = f"{identifier}:{secret}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode("ascii")).decode("ascii")
        else:
            form["client_id"] = provider.client_id
            form["client_secret"] = provider.client_secret
        try:
            body = self.fetch("POST", endpoint, headers=headers, form=form)
        except OAuthError as error:
            raise OAuthError(f"{provider.label} rejected the sign-in ({error}); start the login again") from error
        if not isinstance(body, dict):
            raise OAuthError(f"{provider.label} returned an invalid token response")
        if body.get("error"):
            raise OAuthError(f"{provider.label} rejected the sign-in; start the login again")
        return body

    def _oidc_identity(self, provider: Provider, pending: PendingAuth, code: str) -> Identity:
        endpoints = self._endpoints(provider)
        methods = endpoints.get("token_endpoint_auth_methods_supported")
        # Basic only when the issuer says it takes nothing else: it is the spec
        # default, but nearly every issuer also takes the secret in the body.
        basic = isinstance(methods, list) and "client_secret_basic" in methods and "client_secret_post" not in methods
        body = self._token_request(provider, pending, code, endpoints["token_endpoint"], basic=basic)
        claims = decode_id_token(body.get("id_token"))
        check_claims(
            claims,
            issuers=provider.issuers,
            client_id=provider.client_id,
            nonce=pending.nonce,
            now=self.clock(),
        )
        if provider.hosted_domain:
            # The `hd` request parameter is a UI hint anyone can edit out; this
            # claim, from the TLS-delivered id_token, is the enforcement.
            hosted = claims.get("hd")
            if not isinstance(hosted, str) or hosted.lower() != provider.hosted_domain:
                raise OAuthError(f"this {provider.label} account is not in the {provider.hosted_domain} domain")
        email = claims.get("email")
        verified = (
            provider.email_linking
            and isinstance(email, str)
            and "@" in email
            and claims.get("email_verified") is True
        )
        return Identity(
            provider=provider.name,
            subject=claims["sub"],
            emails=(email.strip().lower(),) if verified else (),
        )

    def _github_identity(self, provider: Provider, pending: PendingAuth, code: str) -> Identity:
        body = self._token_request(provider, pending, code, GITHUB_TOKEN_URL)
        access_token = body.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise OAuthError("GitHub did not return an access token; start the login again")
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        account = self.fetch("GET", GITHUB_USER_URL, headers=headers)
        identifier = account.get("id") if isinstance(account, dict) else None
        if not isinstance(identifier, int) or isinstance(identifier, bool):
            raise OAuthError("GitHub returned an invalid user")
        if not provider.email_linking:
            return Identity(provider=provider.name, subject=str(identifier))
        listed = self.fetch("GET", GITHUB_EMAILS_URL, headers=headers)
        entries = [entry for entry in listed if isinstance(entry, dict)] if isinstance(listed, list) else []
        # The primary address first; only addresses GitHub has verified count.
        entries.sort(key=lambda entry: entry.get("primary") is not True)
        emails: list[str] = []
        for entry in entries:
            address = entry.get("email")
            if entry.get("verified") is True and isinstance(address, str) and "@" in address:
                address = address.strip().lower()
                if address not in emails:
                    emails.append(address)
        return Identity(provider=provider.name, subject=str(identifier), emails=tuple(emails))


# ------------------------------------------------------------------------ pages

_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>__TITLE__</title>
<style nonce="__NONCE__">
  :root {
    --bg: #f6f7f9; --card: #ffffff; --text: #1b1f24; --muted: #59636e; --line: #d5dae0;
    --ok-bg: #e6f4ea; --ok-text: #1e5e2f; --err-bg: #fde8e8; --err-text: #8a1c1c; --code-bg: #eef1f4;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f1215; --card: #171b20; --text: #e6e9ec; --muted: #9aa4ae; --line: #2c333b;
      --ok-bg: #12321d; --ok-text: #9fe0b0; --err-bg: #3a1414; --err-text: #f3a6a6; --code-bg: #20262d;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px;
    background: var(--bg); color: var(--text);
    font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  main { width: 100%; max-width: 480px; background: var(--card); border: 1px solid var(--line);
         border-radius: 12px; padding: 28px; }
  h1 { font-size: 1.35rem; margin: 0 0 16px; }
  .message { padding: 12px; border-radius: 8px; font-size: .95rem; }
  .ok { background: var(--ok-bg); color: var(--ok-text); }
  .err { background: var(--err-bg); color: var(--err-text); }
  p.note { color: var(--muted); font-size: .92rem; margin: 16px 0 6px; }
  ul { margin: 0; padding: 0; list-style: none; }
  li code { display: block; background: var(--code-bg); border-radius: 6px; padding: 6px 8px;
            margin: 4px 0; word-break: break-all; font-size: .9rem; }
  form { margin-top: 18px; }
  .submit {
    width: 100%; padding: 11px; border: 0; border-radius: 8px; background: #2f6feb; color: #fff;
    font: inherit; font-weight: 600; cursor: pointer;
  }
</style>
</head>
<body>
<main>
  <h1>__TITLE__</h1>
  <div class="message __KIND__" role="status">__MESSAGE__</div>
  __DETAILS__
</main>
</body>
</html>
"""


def render_page(
    *,
    title: str,
    message: str,
    ok: bool,
    nonce: str,
    details: tuple[str, ...] = (),
    note: str = "",
    form_action: str = "",
    form_token: str = "",
    submit: str = "",
) -> str:
    """A small self-contained result page (inline styles only, no script).

    With `form_action`, the page ends in a POST form that carries `form_token`
    in a hidden field and one button labelled `submit`.
    """
    block = ""
    if details:
        items = "".join(f"<li><code>{escape(item)}</code></li>" for item in details)
        block = f'<p class="note">{escape(note)}</p><ul>{items}</ul>'
    if form_action:
        block += (
            f'<form method="post" action="{escape(form_action)}">'
            f'<input type="hidden" name="token" value="{escape(form_token)}">'
            f'<button class="submit" type="submit">{escape(submit)}</button></form>'
        )
    values = {
        "NONCE": nonce,
        "TITLE": escape(title),
        "KIND": "ok" if ok else "err",
        "MESSAGE": escape(message),
        "DETAILS": block,
    }
    # One pass, so a value that happens to contain a placeholder is not expanded.
    return re.sub(r"__(NONCE|TITLE|KIND|MESSAGE|DETAILS)__", lambda match: values[match.group(1)], _PAGE)
