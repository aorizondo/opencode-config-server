"""HTTP surface of the enterprise configuration server.

    GET  /.well-known/opencode          public    discovery manifest (bash login: Linux, macOS)
    GET  /windows/.well-known/opencode  public    discovery manifest (PowerShell login: Windows)
    GET  /login.ps1                     public    the Windows login script the manifest pins
    POST /auth/token                    static    credentials -> session token
    POST /auth/device                   public    start a browser login (code pair)
    POST /auth/device/token             device    browser-approved code -> session token
    GET  /login                         public    browser login page
    POST /login/approve                 static    credentials + code -> approve the login
    GET  /login/oauth/{provider}        public    start a Google / GitHub / OIDC sign-in for a code
    GET  /login/oauth/{provider}/callback  public  where the provider returns; approves a linked account
    GET  /config/opencode.json          bearer    corporate configuration
    GET  /skills/{token}/index.json     in-path   remote skill index
    GET  /skills/{token}/{name}/{file}  in-path   remote skill file
    GET  /bootstrap/install.sh          bearer    one-off installer (install.ps1 on Windows)
    GET  /bootstrap/names               bearer    names of the variables that apply to the employee
    POST /bootstrap/own-env             bearer    which of them the employee defines themselves
    GET  /bootstrap/skill-names         bearer    every published skill name (unfiltered)
    POST /bootstrap/own-skills          bearer    corporate skill names the employee has their own of
    GET  /bootstrap/env                 bearer    variables to set in the machine's OpenCode service
    GET  /health                        public    liveness, no secrets
    GET  /admin, /admin/api/...         admin     web admin panel (only with OCS_ADMIN_TOKEN)

Only the manifest, /health, the login page, the start of a browser login and the
provider sign-in redirects are unauthenticated. None of them returns a secret:
the manifest holds the login command and where the configuration lives, and a
browser login only yields a token once someone has approved its code with valid
credentials or a linked identity-provider account.
"""

# No `from __future__ import annotations` here on purpose: FastAPI resolves
# string annotations against module globals only, and the dependencies below are
# closures over create_app's locals. Deferred annotations make it fail to see
# the `Depends(...)` markers and treat them as query parameters instead.
import base64
import binascii
import html
import logging
import secrets
import time
import urllib.parse
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from . import admin, configdoc, manifest, oauth, skills, variables
from .auth import (
    VIRTUAL_KEY_PREFIX,
    VIRTUAL_KEY_SUBJECT,
    AuthError,
    BifrostKeys,
    BifrostUnavailable,
    Claims,
    RateLimiter,
    SessionTokens,
    User,
    UserStore,
)
from .device import DeviceError, DeviceFlow, format_user_code, normalize_user_code
from .oauth import OAuthError
from .settings import Settings
from .settings import load as load_settings

logger = logging.getLogger("opencode_config_server")

NO_STORE = {"Cache-Control": "no-store"}

_LOGIN_PAGE = Path(__file__).with_name("login.html")


class DeviceTokenRequest(BaseModel):
    device_code: str


class OwnEnvReport(BaseModel):
    names: list[str] = []


class ApproveRequest(BaseModel):
    user_code: str
    api_key: str | None = None
    username: str | None = None
    password: str | None = None


def _device_error(error: DeviceError) -> JSONResponse:
    """RFC 8628 error shape; `detail` keeps the login script's parser working."""
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"error": error.code, "detail": str(error)},
        headers=NO_STORE,
    )


def _unauthorized(detail: str, *, scheme: str = "Bearer") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": scheme},
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or load_settings()
    users = UserStore(config.users_file)
    tokens = SessionTokens(config.session_secret, ttl_days=config.token_ttl_days)
    limiter = RateLimiter(
        attempts=config.rate_limit_attempts,
        window_seconds=config.rate_limit_window_seconds,
    )
    #: Starting a provider sign-in is not a failed credential: own, larger budget.
    start_limiter = RateLimiter(
        attempts=config.oauth_start_attempts,
        window_seconds=config.rate_limit_window_seconds,
    )
    devices = DeviceFlow(ttl_seconds=config.device_ttl_seconds)
    values = variables.VariableStore(config.variables_file)
    own_names = variables.EmployeeNames(config.state_dir / "employee-env.json")
    own_skills = variables.EmployeeNames(config.state_dir / "employee-skills.json")
    bifrost = BifrostKeys(config.bifrost_url) if config.bifrost_url else None
    oauth_login = oauth.OAuthLogin(config)
    # Where the app lives as the browser sees it (a sub-path behind a proxy):
    # cookies are scoped to it, so they must carry the prefix.
    url_prefix = urllib.parse.urlsplit(config.base_url).path.rstrip("/")
    access_log = logging.getLogger("uvicorn.access")
    if not any(isinstance(item, oauth.RedactQuery) for item in access_log.filters):
        access_log.addFilter(oauth.RedactQuery())
    if config.oauth_incomplete:
        logger.warning(
            "sign-in with %s is NOT enabled: some of its OCS_* variables are missing (see .env.example)",
            ", ".join(config.oauth_incomplete),
        )

    app = FastAPI(
        title="OpenCode Enterprise Config Server",
        description="Serves the corporate OpenCode configuration below each employee's own settings.",
        version="2.0.0",
        # No CORS: every client is the harness or curl, never a browser.
    )
    app.state.settings = config
    app.state.users = users
    app.state.tokens = tokens
    app.state.limiter = limiter
    app.state.devices = devices
    app.state.oauth = oauth_login

    def client_key(request: Request) -> str:
        peer = request.client.host if request.client else "unknown"
        if not config.trust_proxy:
            return peer
        # Each proxy appends the address it saw to the RIGHT of X-Forwarded-For.
        # Whatever is further left was written by the client, so the left-most
        # entry is the one a client can forge. Count from the right instead.
        forwarded = [
            hop.strip()
            for line in request.headers.getlist("x-forwarded-for")
            for hop in line.split(",")
            if hop.strip()
        ]
        if len(forwarded) < config.trusted_proxy_hops:
            # Fewer hops than there should be: the header did not pass through
            # the proxies we trust, so it says nothing reliable.
            return peer
        return forwarded[-config.trusted_proxy_hops]

    def verify_session(token: str) -> Claims:
        """Check signature, expiry, and that the account is still entitled."""
        claims = tokens.verify(token)
        if claims.subject.startswith(VIRTUAL_KEY_SUBJECT):
            # Opened with a Bifrost virtual key: there is no users.json entry to
            # consult, so these sessions are short lived (OCS_VK_TOKEN_TTL_DAYS).
            if bifrost is None:
                raise AuthError("virtual-key sessions are no longer accepted; run `opencode auth login` again")
            return claims
        user = users.get(claims.subject)
        if user is None:
            raise AuthError(f"account {claims.subject!r} no longer exists")
        if user.disabled:
            raise AuthError(f"account {claims.subject!r} is disabled")
        if user.version != claims.version:
            raise AuthError("session token has been revoked; run `opencode auth login` again")
        return claims

    def check_database(*, virtual_key: bool = False) -> None:
        if virtual_key and users.missing:
            # No users.json at all (a fresh server, or one that only takes
            # Bifrost keys): nothing can be registered to an account, so a
            # virtual key needs nothing from it -- Bifrost decides. Passwords
            # and local keys still get the 503 below: a file that went missing
            # by accident must not read as "wrong password" to every employee.
            return
        database_error = users.error
        if database_error:
            logger.error("user database problem: %s", database_error)
            if users.count() == 0:
                # Nothing usable in memory either: this is a server fault and
                # must not be reported as a bad password. With a usable snapshot
                # we keep authenticating, so one typo during an edit does not
                # lock the whole company out.
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="the corporate user database is unavailable; contact IT",
                )

    def throttle(bucket: str) -> None:
        try:
            limiter.check(bucket)
        except AuthError as error:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(error)) from error

    async def authenticate_key(key: str) -> User:
        """A key registered in users.json, or a Bifrost virtual key checked live.

        A Bifrost key can also be registered to an account (pasted in the admin
        panel), so one key serves both. It then signs in as that account --
        revocable like any other -- and, when Bifrost is configured, Bifrost must
        still report it active: switching it off there cuts the next sign-in.
        """
        if not key.startswith(VIRTUAL_KEY_PREFIX):
            return users.authenticate_api_key(key)
        registered = users.find_api_key(key)
        if registered is not None and registered.disabled:
            raise AuthError(f"account {registered.name!r} is disabled")
        if bifrost is None:
            if registered is None:
                raise AuthError("Bifrost virtual keys are not accepted by this server")
            return registered
        try:
            checked = await run_in_threadpool(bifrost.authenticate, key)
            return registered or checked
        except BifrostUnavailable as error:
            # Bifrost being down is not the employee's fault: no rate-limit strike.
            logger.error("cannot validate a virtual key: %s", error)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="cannot validate the virtual key right now (Bifrost unavailable); retry later",
            ) from error

    def token_response(user: User) -> JSONResponse:
        ttl = config.vk_token_ttl_days * 86_400 if user.name.startswith(VIRTUAL_KEY_SUBJECT) else None
        token, claims = tokens.issue(user, ttl_seconds=ttl)
        logger.info("issued session token for %s (expires %s)", claims.subject, claims.expires_at)
        return JSONResponse(
            content={"token": token, "subject": claims.subject, "expires_at": claims.expires_at},
            headers=NO_STORE,
        )

    def bearer_claims(authorization: Annotated[str | None, Header()] = None) -> Claims:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise _unauthorized("a corporate session token is required")
        try:
            return verify_session(authorization[7:].strip())
        except AuthError as error:
            raise _unauthorized(str(error)) from error

    def path_claims(token: str) -> Claims:
        """Skill downloads carry no headers, so the token arrives in the path."""
        try:
            return verify_session(token)
        except AuthError as error:
            # 404 rather than 401: nothing here should hint at a valid namespace,
            # and the harness only logs a warning either way.
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error

    @app.get("/.well-known/opencode", tags=["discovery"])
    async def discovery() -> JSONResponse:
        """Public manifest. `opencode auth login <origin>` starts here."""
        return JSONResponse(content=manifest.build(config))

    @app.get(manifest.WINDOWS_PATH + "/.well-known/opencode", tags=["discovery"])
    async def windows_discovery() -> JSONResponse:
        """Same, for `opencode auth login <origin>/windows`: logs in with PowerShell."""
        return JSONResponse(content=manifest.build(config, windows=True))

    @app.get("/login.ps1", tags=["discovery"])
    async def powershell_login() -> Response:
        """The Windows login script. Public, like the bash one inlined in the
        manifest; the Windows manifest pins its SHA-256."""
        return Response(content=manifest.powershell_script(), media_type="text/plain; charset=utf-8", headers=NO_STORE)

    @app.post("/auth/token", tags=["auth"])
    async def issue_token(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        x_api_key: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        """Exchange static credentials for a signed session token."""
        bucket = client_key(request)
        throttle(bucket)
        check_database(virtual_key=bool(x_api_key) and x_api_key.strip().startswith(VIRTUAL_KEY_PREFIX))

        try:
            if x_api_key:
                user = await authenticate_key(x_api_key.strip())
            elif authorization and authorization.lower().startswith("basic "):
                try:
                    decoded = base64.b64decode(authorization[6:].strip(), validate=True).decode("utf-8")
                    name, _, password = decoded.partition(":")
                except (binascii.Error, UnicodeDecodeError) as error:
                    raise AuthError("malformed Basic credentials") from error
                user = users.authenticate_password(name, password)
            else:
                raise _unauthorized(
                    "send either an X-Api-Key header or HTTP Basic credentials",
                    scheme='Basic realm="opencode-corp"',
                )
        except AuthError as error:
            limiter.record_failure(bucket)
            logger.warning("login rejected from %s: %s", bucket, error)
            raise _unauthorized(str(error), scheme='Basic realm="opencode-corp"') from error

        limiter.reset(bucket)
        return token_response(user)

    # -- browser login (RFC 8628 shape) -------------------------------------
    # The login command cannot prompt (stdin is /dev/null) and runs with the
    # OpenCode server's environment, not the employee's shell. So it asks for a
    # code pair, sends the employee to /login, and polls until they approve.

    @app.post("/auth/device", tags=["auth"])
    async def device_start(request: Request) -> JSONResponse:
        """Start a browser login. Returns the code pair the login script needs."""
        throttle(client_key(request))
        try:
            grant = devices.start()
        except DeviceError as error:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(error)) from error
        verification = f"{config.base_url}/login"
        return JSONResponse(
            content={
                "device_code": grant.device_code,
                "user_code": format_user_code(grant.user_code),
                "verification_uri": verification,
                "verification_uri_complete": f"{verification}?code={grant.user_code}",
                "expires_in": devices.ttl_seconds,
                "interval": grant.interval,
            },
            headers=NO_STORE,
        )

    @app.post("/auth/device/token", tags=["auth"])
    async def device_token(body: DeviceTokenRequest) -> JSONResponse:
        """Polled by the login script; yields the session token exactly once."""
        try:
            subject = devices.poll(body.device_code)
        except DeviceError as error:
            return _device_error(error)
        if subject.startswith(VIRTUAL_KEY_SUBJECT):
            # Bifrost vouched for the key a moment ago in /login/approve.
            return token_response(User(name=subject))
        user = users.get(subject)
        if user is None or user.disabled:
            return _device_error(DeviceError("access_denied", f"account {subject!r} cannot sign in"))
        return token_response(user)

    @app.get("/login", tags=["auth"], response_class=HTMLResponse)
    async def login_page(request: Request, code: str = "") -> HTMLResponse:
        """The page the employee opens; it posts to /login/approve."""
        nonce = secrets.token_urlsafe(16)
        prefill = normalize_user_code(code)[:16]
        # Provider sign-ins can only be started from this page: it hands the
        # browser a secret cookie and puts the same value in the buttons' URLs.
        # A link on another site cannot know the value (see SECURITY.md).
        login_value = request.cookies.get(oauth.LOGIN_COOKIE, "")
        if not 32 <= len(login_value) <= 64:
            login_value = secrets.token_urlsafe(32)
        page = (
            _LOGIN_PAGE.read_text(encoding="utf-8")
            .replace("__OAUTH__", oauth_buttons(login_value))
            .replace("__NONCE__", nonce)
            .replace("__HOST__", html.escape(config.base_url))
            .replace("__CODE__", html.escape(format_user_code(prefill) if prefill else ""))
        )
        response = HTMLResponse(
            content=page,
            headers={
                **NO_STORE,
                # Everything is inline and nonce'd; the page only talks to us.
                "Content-Security-Policy": (
                    f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                    "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
                ),
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )
        if oauth_login.enabled:
            response.set_cookie(
                oauth.LOGIN_COOKIE,
                login_value,
                max_age=3600,
                # /login itself must see it too, to keep one value across tabs.
                path=f"{url_prefix}/login",
                httponly=True,
                secure=config.production,
                # Strict: not sent on a navigation that starts on another site.
                samesite="strict",
            )
        return response

    @app.post("/login/approve", tags=["auth"])
    async def login_approve(request: Request, body: ApproveRequest) -> JSONResponse:
        """Check the employee's credentials, then approve the code they typed.

        Credentials travel in the JSON body, never in a cookie, so there is no
        session for a cross-site request to ride on.
        """
        bucket = client_key(request)
        throttle(bucket)
        check_database(virtual_key=bool(body.api_key) and body.api_key.strip().startswith(VIRTUAL_KEY_PREFIX))
        try:
            devices.pending(body.user_code)
        except DeviceError as error:
            limiter.record_failure(bucket)
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
        try:
            if body.api_key:
                user = await authenticate_key(body.api_key.strip())
            elif body.username:
                user = users.authenticate_password(body.username.strip(), body.password or "")
            else:
                raise AuthError("enter an API key, or a username and password")
        except AuthError as error:
            limiter.record_failure(bucket)
            logger.warning("browser login rejected from %s: %s", bucket, error)
            raise _unauthorized(str(error)) from error
        try:
            devices.approve(body.user_code, user.name)
        except DeviceError as error:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
        limiter.reset(bucket)
        logger.info("browser login approved for %s", user.name)
        return JSONResponse(content={"status": "approved", "subject": user.name}, headers=NO_STORE)

    # -- browser login with Google / GitHub / OIDC (oauth.py) ----------------
    # Same device flow, another way to prove who is at the browser. The provider
    # only vouches for an identity; users.json decides whether it may sign in.

    def oauth_buttons(login_value: str) -> str:
        """The provider buttons. `data-login` is the value of the login cookie,
        which the start route demands back in its query (see `oauth_start`)."""
        if not oauth_login.enabled:
            return ""
        buttons = "".join(
            f'<button type="button" class="oauth-btn" data-provider="{name}" '
            f'data-login="{html.escape(login_value)}">'
            f"Continue with {html.escape(oauth_login.label(name))}</button>"
            for name in oauth_login.enabled
        )
        return f'<div class="oauth">{buttons}<p class="note">Or use a key or a password:</p></div>'

    def oauth_page(
        status_code: int,
        *,
        title: str,
        message: str,
        ok: bool = False,
        provider: str | None = None,
        details: tuple[str, ...] = (),
        note: str = "",
        form_token: str = "",
        submit: str = "",
        clear_confirm: bool = False,
    ) -> HTMLResponse:
        """A result page. It always clears the state cookie: it is single use.

        With `form_token` the page asks for a click: a POST form to the confirm
        route, the only place a provider sign-in approves a device code.
        """
        nonce = secrets.token_urlsafe(16)
        form_action_policy = "'self'" if form_token else "'none'"
        response = HTMLResponse(
            content=oauth.render_page(
                title=title,
                message=message,
                ok=ok,
                nonce=nonce,
                details=details,
                note=note,
                form_action=f"{url_prefix}/login/oauth/confirm" if form_token else "",
                form_token=form_token,
                submit=submit,
            ),
            status_code=status_code,
            headers={
                **NO_STORE,
                "Content-Security-Policy": (
                    f"default-src 'none'; style-src 'nonce-{nonce}'; form-action {form_action_policy}; "
                    "frame-ancestors 'none'; base-uri 'none'"
                ),
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )
        if provider:
            response.delete_cookie(oauth.STATE_COOKIE, path=f"{url_prefix}/login/oauth/{provider}/callback")
        if clear_confirm:
            response.delete_cookie(oauth.CONFIRM_COOKIE, path=f"{url_prefix}/login/oauth/confirm")
        return response

    def over_limit(bucket: str, *, limit: RateLimiter = limiter) -> bool:
        try:
            limit.check(bucket)
        except AuthError:
            return True
        return False

    def cross_site(request: Request) -> bool:
        """The browser says this request was not triggered from our own pages.

        Sec-Fetch-Site is sent by every current browser and cannot be set by a
        web page; a client that omits it (curl, old browsers) is judged by the
        cookie checks alone.
        """
        site = request.headers.get("sec-fetch-site")
        return site is not None and site != "same-origin"

    @app.get("/login/oauth/{provider}", tags=["auth"], response_class=HTMLResponse)
    async def oauth_start(request: Request, provider: str, code: str = "", login: str = "") -> Response:
        """Send the employee to the identity provider, remembering which code to approve.

        Only the buttons of our own login page may start one. Otherwise anyone
        could post a link `…/login/oauth/github?code=<their device code>`: a
        victim who is already signed in at the provider would be bounced back
        straight away, and their account would approve the attacker's login.
        So the start needs the login page's secret cookie *and* the same value
        in the query (which a page on another site cannot know), and refuses
        requests the browser itself flags as cross-site.
        """
        if provider not in oauth_login.enabled:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown sign-in provider")
        bucket = f"oauth-start:{client_key(request)}"
        if over_limit(bucket, limit=start_limiter):
            return oauth_page(
                status.HTTP_429_TOO_MANY_REQUESTS,
                title="Too many attempts",
                message="Too many sign-in attempts. Wait a few minutes and try again.",
            )
        start_limiter.record_failure(bucket)  # counts every start: each one costs an outbound call
        cookie = request.cookies.get(oauth.LOGIN_COOKIE, "")
        from_login_page = bool(login and cookie) and secrets.compare_digest(login.encode(), cookie.encode())
        if cross_site(request) or not from_login_page:
            logger.warning(
                "%s sign-in start refused from %s: not started from the login page", provider, client_key(request)
            )
            return oauth_page(
                status.HTTP_400_BAD_REQUEST,
                title="Sign-in failed",
                message=(
                    "Sign-in with an identity provider can only start from the login page that "
                    "opencode auth login printed. Open that link and press the button there."
                ),
            )
        try:
            grant = devices.pending(code)
        except DeviceError as error:
            return oauth_page(status.HTTP_400_BAD_REQUEST, title="Sign-in failed", message=str(error))
        try:
            state, url = await run_in_threadpool(oauth_login.begin, provider, grant.user_code, grant.expires_at)
        except OAuthError as error:
            logger.error("cannot start %s sign-in: %s", provider, error)
            return oauth_page(
                status.HTTP_502_BAD_GATEWAY,
                title="Sign-in unavailable",
                message=f"Cannot reach {oauth_login.label(provider)} right now. Try again, or use a key or a password.",
            )
        response = RedirectResponse(url, status_code=status.HTTP_302_FOUND)
        response.headers.update({**NO_STORE, "Referrer-Policy": "no-referrer"})
        response.set_cookie(
            oauth.STATE_COOKIE,
            state,
            max_age=max(1, int(min(grant.expires_at - time.time(), 600))),
            path=f"{url_prefix}/login/oauth/{provider}/callback",
            httponly=True,
            secure=config.production,
            # Lax, not Strict: the provider's redirect back is a cross-site navigation.
            samesite="lax",
        )
        return response

    @app.get("/login/oauth/{provider}/callback", tags=["auth"], response_class=HTMLResponse)
    async def oauth_callback(
        request: Request, provider: str, code: str = "", state: str = "", error: str = ""
    ) -> Response:
        """Where the provider sends the employee back; approves the device code."""
        if provider not in oauth_login.enabled:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown sign-in provider")
        bucket = f"oauth-callback:{client_key(request)}"
        if over_limit(bucket):
            return oauth_page(
                status.HTTP_429_TOO_MANY_REQUESTS,
                title="Too many attempts",
                message="Too many sign-in attempts. Wait a few minutes and try again.",
            )

        def failed(status_code: int, message: str, **extra: Any) -> HTMLResponse:
            limiter.record_failure(bucket)
            return oauth_page(status_code, title="Sign-in failed", message=message, provider=provider, **extra)

        # Burn the state first: whatever else is wrong, it never works twice.
        pending = oauth_login.claim(state) if state else None
        cookie = request.cookies.get(oauth.STATE_COOKIE, "")
        if pending is None:
            return failed(
                status.HTTP_400_BAD_REQUEST,
                "This sign-in is unknown, has expired or was already used. Run the login in OpenCode again.",
            )
        if not cookie or not secrets.compare_digest(cookie.encode(), state.encode()):
            return failed(
                status.HTTP_400_BAD_REQUEST,
                "This sign-in did not start in this browser. Run the login in OpenCode again.",
            )
        if pending.provider != provider:
            return failed(
                status.HTTP_400_BAD_REQUEST,
                "This sign-in was started with a different provider. Run the login in OpenCode again.",
            )
        if error:
            # The provider's own code (access_denied, ...), never its free text.
            shown = "".join(ch for ch in error if ch.isalnum() or ch in "_-")[:40]
            return failed(
                status.HTTP_400_BAD_REQUEST,
                f"{oauth_login.label(provider)} did not complete the sign-in ({shown or 'error'}).",
            )
        if not code:
            return failed(status.HTTP_400_BAD_REQUEST, "The identity provider sent no authorization code.")
        try:
            devices.pending(pending.user_code)
        except DeviceError as device_error:
            return failed(status.HTTP_400_BAD_REQUEST, str(device_error))
        try:
            identity = await run_in_threadpool(oauth_login.complete, pending, code)
        except OAuthError as oauth_error:
            logger.warning("%s sign-in rejected from %s: %s", provider, client_key(request), oauth_error)
            return failed(status.HTTP_400_BAD_REQUEST, str(oauth_error))
        try:
            check_database()
        except HTTPException as database_error:
            return oauth_page(
                database_error.status_code,
                title="Sign-in unavailable",
                message=str(database_error.detail),
                provider=provider,
            )
        candidates = identity.candidates()
        user = users.find_by_identities(candidates)
        if user is None:
            logger.warning("%s sign-in from %s: identity not linked to any account", provider, client_key(request))
            return failed(
                status.HTTP_403_FORBIDDEN,
                f"Your {oauth_login.label(provider)} account is not linked to a company account. "
                "Send IT the identity below so they can link it, or sign in with a key or a password.",
                details=tuple(candidates),
                note="Identity to give IT (any one of them is enough):",
            )
        if user.disabled:
            logger.warning("%s sign-in refused: account %r is disabled", provider, user.name)
            return failed(status.HTTP_403_FORBIDDEN, f"Account {user.name!r} is disabled. Contact IT.")
        # The identity is good, but nothing is approved yet: whoever is at this
        # browser may have been walked here by somebody else's login (their
        # device code, their link). Show the code and ask; the POST below is
        # what approves, within a couple of minutes, in this same browser.
        try:
            grant = devices.pending(pending.user_code)
        except DeviceError as device_error:
            return failed(status.HTTP_400_BAD_REQUEST, str(device_error))
        now = time.time()
        binder = secrets.token_urlsafe(32)
        try:
            token = oauth_login.confirmations.add(
                oauth.Confirmation(
                    user=user.name,
                    user_code=pending.user_code,
                    provider=provider,
                    binder=binder,
                    expires_at=min(grant.expires_at, now + oauth.CONFIRM_TTL_SECONDS),
                ),
                now=now,
            )
        except OAuthError as oauth_error:
            return failed(status.HTTP_503_SERVICE_UNAVAILABLE, str(oauth_error))
        limiter.reset(bucket)
        response = oauth_page(
            status.HTTP_200_OK,
            title="Approve this sign-in?",
            message=(
                f"Approve the OpenCode sign-in as {user.name} for code {format_user_code(pending.user_code)}? "
                "Only continue if your terminal shows this same code."
            ),
            ok=True,
            provider=provider,
            form_token=token,
            submit="Approve sign-in",
            note="If the code does not match, close this tab: someone else may have started this login.",
        )
        response.set_cookie(
            oauth.CONFIRM_COOKIE,
            binder,
            max_age=oauth.CONFIRM_TTL_SECONDS,
            path=f"{url_prefix}/login/oauth/confirm",
            httponly=True,
            secure=config.production,
            # Strict is enough: the form is posted from our own page.
            samesite="strict",
        )
        return response

    @app.post("/login/oauth/confirm", tags=["auth"], response_class=HTMLResponse)
    async def oauth_confirm(request: Request) -> Response:
        """The employee pressed "Approve": only now is the device code approved."""
        bucket = f"oauth-confirm:{client_key(request)}"
        if over_limit(bucket):
            return oauth_page(
                status.HTTP_429_TOO_MANY_REQUESTS,
                title="Too many attempts",
                message="Too many sign-in attempts. Wait a few minutes and try again.",
            )

        def refused(status_code: int, message: str) -> HTMLResponse:
            limiter.record_failure(bucket)
            return oauth_page(status_code, title="Sign-in failed", message=message, clear_confirm=True)

        body = await request.body()
        if len(body) > 2048 or cross_site(request):
            return refused(status.HTTP_400_BAD_REQUEST, "This approval did not come from the sign-in page.")
        fields = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
        token = (fields.get("token") or [""])[0]
        # Burn the token first, like the state: a replay never works.
        confirmation = oauth_login.confirmations.pop(token, now=time.time()) if token else None
        cookie = request.cookies.get(oauth.CONFIRM_COOKIE, "")
        if confirmation is None:
            return refused(
                status.HTTP_400_BAD_REQUEST,
                "This approval is unknown, has expired or was already used. Run the login in OpenCode again.",
            )
        if not cookie or not secrets.compare_digest(cookie.encode(), confirmation.binder.encode()):
            return refused(
                status.HTTP_400_BAD_REQUEST,
                "This approval did not start in this browser. Run the login in OpenCode again.",
            )
        # Everything may have changed in the minute since the callback.
        try:
            check_database()
        except HTTPException as database_error:
            return oauth_page(
                database_error.status_code,
                title="Sign-in unavailable",
                message=str(database_error.detail),
                clear_confirm=True,
            )
        user = users.get(confirmation.user)
        if user is None or user.disabled:
            return refused(status.HTTP_403_FORBIDDEN, "This account can no longer sign in. Contact IT.")
        try:
            devices.approve(confirmation.user_code, user.name)
        except DeviceError as device_error:
            return refused(status.HTTP_400_BAD_REQUEST, str(device_error))
        limiter.reset(bucket)
        logger.info("browser login approved for %s via %s", user.name, confirmation.provider)
        return oauth_page(
            status.HTTP_200_OK,
            title="Signed in",
            message=f"Signed in as {user.name}. Go back to OpenCode: it continues on its own. You can close this tab.",
            ok=True,
            clear_confirm=True,
        )

    @app.get("/config/opencode.json", tags=["config"])
    async def corporate_config(claims: Annotated[Claims, Depends(bearer_claims)]) -> JSONResponse:
        """The document the harness ranks *below* the employee's own files."""
        try:
            document = configdoc.load(config)
        except configdoc.ConfigError as error:
            logger.error("cannot serve corporate config: %s", error)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="the corporate configuration is unavailable; contact IT",
            ) from error
        # {env:NAME} the server defines for this employee is filled in here; any
        # other name is left for OpenCode to resolve on their machine.
        document = variables.apply(
            document, variables.resolve(values.load(), claims.subject, own=own_names.get(claims.subject))
        )
        logger.info("served corporate config to %s", claims.subject)
        return JSONResponse(content=document, headers=NO_STORE)

    @app.get("/skills/{token}/index.json", tags=["skills"])
    async def skill_index(token: str) -> JSONResponse:
        if not config.skills_enabled:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="skills are disabled")
        claims = path_claims(token)
        index = skills.index(config.skills_dir)
        # Skills the employee has their own version of: OpenCode loads remote
        # sources after local folders, so ours would win; leave them out.
        own = own_skills.get(claims.subject)
        index["skills"] = [skill for skill in index["skills"] if skill["name"] not in own]
        return JSONResponse(content=index, headers=NO_STORE)

    @app.get("/skills/{token}/{name}/{file_path:path}", tags=["skills"])
    async def skill_file(token: str, name: str, file_path: str) -> FileResponse:
        if not config.skills_enabled:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="skills are disabled")
        path_claims(token)
        try:
            target = skills.resolve(config.skills_dir, name, file_path)
        except FileNotFoundError as error:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such skill file") from error
        media_type = "text/markdown; charset=utf-8" if target.suffix == ".md" else None
        return FileResponse(target, media_type=media_type, headers=NO_STORE)

    @app.get("/bootstrap/install.ps1", tags=["bootstrap"])
    async def windows_bootstrap(claims: Annotated[Claims, Depends(bearer_claims)]) -> Response:
        return serve_installer(config.windows_bootstrap_file, claims)

    @app.get("/bootstrap/install.sh", tags=["bootstrap"])
    async def bootstrap(claims: Annotated[Claims, Depends(bearer_claims)]) -> Response:
        return serve_installer(config.bootstrap_file, claims)

    def serve_installer(path: Path, claims: Claims) -> Response:
        if not config.bootstrap_enabled:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="bootstrap is disabled")
        try:
            script = path.read_text(encoding="utf-8")
        except OSError as error:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="no bootstrap installer is published",
            ) from error
        logger.info("served %s to %s", path.name, claims.subject)
        media = "text/plain" if path.suffix == ".ps1" else "text/x-shellscript"
        return PlainTextResponse(content=script, media_type=media, headers=NO_STORE)

    def health_report() -> dict[str, Any]:
        problems: list[str] = []
        users.reload(force=True)
        if users.error and not users.missing:
            problems.append(users.error)
        elif users.count() == 0 and not config.bifrost_url:
            # With Bifrost, virtual keys alone are a complete setup.
            problems.append(users.error or "no users are configured")
        try:
            configdoc.load(config)
        except configdoc.ConfigError as error:
            problems.append(str(error))
        values.load()
        if values.error:
            problems.append(f"{values.error} (serving the last good variables)")
        if config.ephemeral_secret:
            problems.append("OCS_SESSION_SECRET is unset: tokens will break on restart")
        return {
            "status": "healthy" if not problems else "degraded",
            "service": "opencode-enterprise-config",
            "users": users.count(),
            "skills": len(skills.discover(config.skills_dir)),
            "problems": problems,
        }

    @app.get("/bootstrap/names", tags=["bootstrap"])
    async def variable_names(claims: Annotated[Claims, Depends(bearer_claims)]) -> PlainTextResponse:
        """Names (never values) of the variables that apply to this employee, so
        the login command can tell which ones they already define themselves."""
        names = sorted(variables.resolve_entries(values.load(), claims.subject))
        return PlainTextResponse(content="".join(f"{name}\n" for name in names), headers=NO_STORE)

    @app.post("/bootstrap/own-env", tags=["bootstrap"])
    async def report_own_env(body: OwnEnvReport, claims: Annotated[Claims, Depends(bearer_claims)]) -> JSONResponse:
        """The login command reports which of those names the employee defines in
        their own environment; the server stops filling them in for them."""
        applicable = set(variables.resolve_entries(values.load(), claims.subject))
        own = {name for name in body.names if name in applicable}
        own_names.set(claims.subject, own)
        if own:
            logger.info("%s keeps their own %s", claims.subject, ", ".join(sorted(own)))
        return JSONResponse(content={"own": sorted(own)}, headers=NO_STORE)

    @app.get("/bootstrap/skill-names", tags=["bootstrap"])
    async def skill_names(claims: Annotated[Claims, Depends(bearer_claims)]) -> PlainTextResponse:
        """Every published skill name, unfiltered: the login compares against this,
        not against the employee's own (already filtered) catalogue."""
        names = sorted(skill.name for skill in skills.discover(config.skills_dir))
        return PlainTextResponse(content="".join(f"{name}\n" for name in names), headers=NO_STORE)

    @app.post("/bootstrap/own-skills", tags=["bootstrap"])
    async def report_own_skills(body: OwnEnvReport, claims: Annotated[Claims, Depends(bearer_claims)]) -> JSONResponse:
        """The login command reports which corporate skill names the employee
        also has in their own skills folder; those are left out of their index,
        because OpenCode would otherwise let the remote one win."""
        published = {skill.name for skill in skills.discover(config.skills_dir)}
        own = {name for name in body.names if name in published}
        own_skills.set(claims.subject, own)
        if own:
            logger.info("%s keeps their own skills %s", claims.subject, ", ".join(sorted(own)))
        return JSONResponse(content={"own": sorted(own)}, headers=NO_STORE)

    @app.get("/bootstrap/env", tags=["bootstrap"])
    async def machine_env(claims: Annotated[Claims, Depends(bearer_claims)]) -> PlainTextResponse:
        """Variables marked for the machine, for the login command to set in the
        environment of the employee's OpenCode service. `NAME base64` per line."""
        body = variables.machine_lines(variables.resolve_entries(values.load(), claims.subject))
        logger.info("served %d machine variables to %s", body.count("\n"), claims.subject)
        return PlainTextResponse(content=body, headers=NO_STORE)

    @app.get("/health", tags=["ops"])
    async def health() -> dict[str, Any]:
        """Deployment self-check. Reports readiness without leaking anything."""
        return health_report()

    if config.admin_token:
        admin.install(
            app, config=config, users=users, values=values, own_names=own_names, own_skills=own_skills,
            limiter=limiter, client_key=client_key, report=health_report,
        )

    return app


#: For `uvicorn opencode_config_server.app:app --factory`. The plain
#: instance lives in main.py so settings errors surface at startup.
app = create_app
