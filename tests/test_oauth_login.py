"""Browser sign-in with Google, GitHub or a generic OIDC issuer.

No test touches the network: the one outbound seam, `app.state.oauth.fetch`, is
replaced by `FakeIdP`, which answers discovery, the token endpoint and GitHub's
API the way the real providers do.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, replace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from opencode_config_server import oauth
from opencode_config_server import settings as settings_module
from opencode_config_server.app import create_app
from opencode_config_server.oauth import AuthStates, Identity, OAuthError, PendingAuth, check_claims

from .conftest import SECRET, write_users

BASE = "https://cfg.corp.example"
ISSUER = "https://sso.corp.example"
GOOGLE = "https://accounts.google.com"
CLIENT_ID = "ocs-oidc-client"
CLIENT_SECRET = "oidc-client-secret-value"
GOOGLE_CLIENT_ID = "google-client.apps.example"
GOOGLE_CLIENT_SECRET = "google-client-secret-value"
GITHUB_CLIENT_ID = "github-client-id"
GITHUB_CLIENT_SECRET = "github-client-secret-value"
AUTH_CODE = "provider-auth-code-123"
GITHUB_TOKEN = "gho_access_token_value"

USERS = [
    {"name": "ana.ruiz", "identities": ["oidc:sub-ana", "google:email:ana@corp.example", "github:583231"]},
    {"name": "bob", "identities": ["oidc:email:bob@corp.example", "github:email:bob@corp.example"]},
    {"name": "ex.employee", "identities": ["oidc:sub-ex"], "disabled": True},
]


def jwt(claims: dict) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{part({'alg': 'RS256'})}.{part(claims)}.not-a-real-signature"


class FakeIdP:
    """Stands in for `fetch_json`: records every call and answers like the providers."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.nonce: str | None = None
        self.subject = "sub-ana"
        self.email: str | None = "ana@corp.example"
        self.email_verified: bool | None = True
        #: id_token claim overrides; a value of None removes the claim.
        self.claims: dict = {}
        self.methods: list[str] | None = None
        self.token_error: OAuthError | None = None
        self.github_id = 583231
        self.github_emails: list[dict] = [{"email": "Ana@Corp.Example", "primary": True, "verified": True}]
        self.discovery_issuer: dict[str, str] = {}

    def __call__(self, method, url, *, headers=None, form=None, timeout=None):
        self.calls.append({"method": method, "url": url, "headers": headers or {}, "form": form})
        for issuer, token_url, authorize in (
            (ISSUER, f"{ISSUER}/token", f"{ISSUER}/authorize"),
            (GOOGLE, "https://oauth2.googleapis.com/token", f"{GOOGLE}/o/oauth2/v2/auth"),
        ):
            if url == f"{issuer}/.well-known/openid-configuration":
                document = {
                    "issuer": self.discovery_issuer.get(issuer, issuer),
                    "authorization_endpoint": authorize,
                    "token_endpoint": token_url,
                }
                if self.methods is not None:
                    document["token_endpoint_auth_methods_supported"] = self.methods
                return document
            if url == token_url:
                return self._id_token_response(issuer, form or {})
        if url == oauth.GITHUB_TOKEN_URL:
            if self.token_error:
                raise self.token_error
            return {"access_token": GITHUB_TOKEN, "token_type": "bearer"}
        if url == oauth.GITHUB_USER_URL:
            assert headers["Authorization"] == f"Bearer {GITHUB_TOKEN}"
            return {"id": self.github_id, "login": "octo"}
        if url == oauth.GITHUB_EMAILS_URL:
            assert headers["Authorization"] == f"Bearer {GITHUB_TOKEN}"
            return self.github_emails
        raise AssertionError(f"unexpected outbound call: {method} {url}")

    def _id_token_response(self, issuer: str, form: dict) -> dict:
        if self.token_error:
            raise self.token_error
        now = int(time.time())
        claims = {
            "iss": issuer,
            "aud": form.get("client_id", CLIENT_ID),
            "sub": self.subject,
            "iat": now - 5,
            "exp": now + 3600,
            "nonce": self.nonce,
        }
        if self.email is not None:
            claims["email"] = self.email
            if self.email_verified is not None:
                claims["email_verified"] = self.email_verified
        claims.update(self.claims)
        return {"id_token": jwt({key: value for key, value in claims.items() if value is not None})}

    def token_calls(self) -> list[dict]:
        return [call for call in self.calls if call["method"] == "POST"]


@dataclass
class Env:
    app: object
    client: httpx.AsyncClient
    idp: FakeIdP
    config: settings_module.Settings


def oauth_settings(settings: settings_module.Settings, **extra) -> settings_module.Settings:
    return replace(
        settings,
        oidc_issuer=ISSUER,
        oidc_client_id=CLIENT_ID,
        oidc_client_secret=CLIENT_SECRET,
        google_client_id=GOOGLE_CLIENT_ID,
        google_client_secret=GOOGLE_CLIENT_SECRET,
        github_client_id=GITHUB_CLIENT_ID,
        github_client_secret=GITHUB_CLIENT_SECRET,
        **extra,
    )


@pytest.fixture
def idp() -> FakeIdP:
    return FakeIdP()


async def open_env(config: settings_module.Settings, idp: FakeIdP):
    app = create_app(config)
    app.state.oauth.fetch = idp
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
        yield Env(app, client, idp, config)


@pytest.fixture
async def env(settings, config_dir, idp):
    write_users(config_dir, USERS)
    async for instance in open_env(oauth_settings(settings), idp):
        yield instance


async def device_grant(env: Env) -> dict:
    response = await env.client.post("/auth/device")
    assert response.status_code == 200, response.text
    return response.json()


async def login_page_value(env: Env) -> str:
    """What the real login page does: set the cookie, hand the value to its buttons."""
    page = await env.client.get("/login")
    found = re.search(r'data-login="([^"]+)"', page.text)
    assert found, page.text
    return found.group(1)


async def start(env: Env, provider: str, code: str, **extra) -> httpx.Response:
    """Press a provider button on the login page."""
    params = {"code": code, "login": await login_page_value(env), **extra}
    return await env.client.get(f"/login/oauth/{provider}", params=params)


async def begin(env: Env, provider: str, grant: dict) -> tuple[str, dict[str, str]]:
    """Start a sign-in; returns the state and the authorize URL's parameters."""
    response = await start(env, provider, grant["user_code"])
    assert response.status_code == 302, response.text
    params = {key: values[0] for key, values in parse_qs(urlsplit(response.headers["location"]).query).items()}
    env.idp.nonce = params.get("nonce")
    return params["state"], params


async def callback(env: Env, provider: str, state: str, **query: str) -> httpx.Response:
    params = {"code": AUTH_CODE, "state": state, **query}
    return await env.client.get(f"/login/oauth/{provider}/callback", params=params)


async def device_status(env: Env, grant: dict) -> dict:
    response = await env.client.post("/auth/device/token", json={"device_code": grant["device_code"]})
    return response.json()


def confirm_token(page: httpx.Response) -> str:
    found = re.search(r'name="token" value="([^"]+)"', page.text)
    assert found, page.text
    return found.group(1)


async def approve(env: Env, page: httpx.Response, **headers: str) -> httpx.Response:
    """Press "Approve sign-in" on the confirmation page."""
    return await env.client.post("/login/oauth/confirm", data={"token": confirm_token(page)}, headers=headers)


async def sign_in(env: Env, provider: str = "oidc", *, press: bool = True) -> tuple[httpx.Response, dict]:
    """The whole browser side: button, provider, callback and, for a linked
    account, the click on the confirmation page. Returns the last page shown."""
    grant = await device_grant(env)
    state, _ = await begin(env, provider, grant)
    response = await callback(env, provider, state)
    if press and "Approve sign-in" in response.text:
        response = await approve(env, response)
    return response, grant


# ---------------------------------------------------------------------- settings


class TestSettings:
    def load(self, tmp_path, **overrides):
        return settings_module.load(
            base_url="https://cfg.corp.example",
            config_dir=tmp_path,
            session_secret=SECRET,
            **overrides,
        )

    def test_nothing_is_enabled_by_default(self, tmp_path):
        config = self.load(tmp_path)
        assert config.oauth_providers == ()
        assert config.oauth_incomplete == ()
        assert config.oidc_label == "SSO"
        assert config.oidc_scopes == "openid email profile"

    def test_each_provider_needs_all_of_its_variables(self, tmp_path):
        config = self.load(
            tmp_path,
            google_client_id="a",
            google_client_secret="b",
            github_client_id="c",
            github_client_secret="d",
            oidc_issuer=ISSUER,
            oidc_client_id="e",
            oidc_client_secret="f",
        )
        assert config.oauth_providers == ("google", "github", "oidc")

    @pytest.mark.parametrize(
        ("overrides", "provider"),
        [
            ({"google_client_id": "a"}, "google"),
            ({"github_client_secret": "b"}, "github"),
            ({"oidc_issuer": ISSUER, "oidc_client_id": "a"}, "oidc"),
        ],
    )
    def test_a_half_configured_provider_stays_disabled_and_is_reported(self, tmp_path, overrides, provider):
        config = self.load(tmp_path, **overrides)
        assert config.oauth_providers == ()
        assert config.oauth_incomplete == (provider,)

    def test_variables_come_from_the_environment(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OCS_GITHUB_CLIENT_ID", " gh-id ")
        monkeypatch.setenv("OCS_GITHUB_CLIENT_SECRET", "gh-secret")
        monkeypatch.setenv("OCS_OIDC_LABEL", "Corp SSO")
        config = self.load(tmp_path)
        assert config.oauth_providers == ("github",)
        assert config.github_client_id == "gh-id"
        assert config.oidc_label == "Corp SSO"

    def test_secrets_stay_out_of_the_repr(self, tmp_path):
        config = self.load(tmp_path, github_client_id="x", github_client_secret="hunter2-secret")
        assert "hunter2-secret" not in repr(config)

    def test_production_requires_an_https_issuer(self, tmp_path):
        with pytest.raises(settings_module.SettingsError, match="OCS_OIDC_ISSUER must be https"):
            self.load(tmp_path, environment="production", oidc_issuer="http://sso.corp.example")
        config = self.load(tmp_path, environment="production", oidc_issuer=ISSUER)
        assert config.oidc_issuer == ISSUER

    def test_development_allows_a_plain_http_issuer(self, tmp_path):
        assert self.load(tmp_path, oidc_issuer="http://localhost:8080/realms/dev").oidc_issuer.startswith("http://")

    def test_production_still_requires_an_https_base_url(self, tmp_path):
        with pytest.raises(settings_module.SettingsError, match="OCS_BASE_URL"):
            settings_module.load(
                environment="production",
                base_url="http://cfg.corp.example",
                config_dir=tmp_path,
                session_secret=SECRET,
                github_client_id="a",
                github_client_secret="b",
            )

    def test_the_scopes_must_include_openid(self, tmp_path):
        with pytest.raises(settings_module.SettingsError, match="openid"):
            self.load(tmp_path, oidc_issuer=ISSUER, oidc_scopes="email profile")

    def test_an_issuer_must_be_a_url(self, tmp_path):
        with pytest.raises(settings_module.SettingsError, match="http"):
            self.load(tmp_path, oidc_issuer="sso.corp.example")


# --------------------------------------------------------------------- login page


class TestLoginPage:
    async def test_no_provider_no_buttons(self, client):
        page = (await client.get("/login?code=ABCD-EFGH")).text
        assert "Continue with" not in page
        assert "__OAUTH__" not in page

    async def test_a_button_per_enabled_provider(self, env):
        page = (await env.client.get("/login?code=ABCD-EFGH")).text
        assert "Continue with Google" in page
        assert "Continue with GitHub" in page
        assert 'data-provider="oidc"' in page
        assert page.index("Google") < page.index("GitHub")
        assert 'id="tab-key"' in page, "the key and password tabs stay"

    async def test_only_configured_providers_show(self, settings, idp):
        config = replace(settings, github_client_id="a", github_client_secret="b")
        async for instance in open_env(config, idp):
            page = (await instance.client.get("/login")).text
            assert "Continue with GitHub" in page
            assert "Google" not in page

    async def test_the_label_is_escaped(self, settings, idp):
        config = oauth_settings(settings, oidc_label='<img src=x onerror="alert(1)">')
        async for instance in open_env(config, idp):
            page = (await instance.client.get("/login")).text
            assert "<img" not in page
            assert "&lt;img" in page

    async def test_the_page_policy_still_forbids_inline_script_without_a_nonce(self, env):
        response = await env.client.get("/login")
        assert "script-src 'nonce-" in response.headers["content-security-policy"]


# --------------------------------------------------------------------- the start


class TestStart:
    async def test_redirects_to_the_issuer_with_the_whole_request(self, env):
        grant = await device_grant(env)
        response = await start(env, "oidc", grant["user_code"])
        assert response.status_code == 302
        location = urlsplit(response.headers["location"])
        assert f"{location.scheme}://{location.netloc}{location.path}" == f"{ISSUER}/authorize"
        params = {key: values[0] for key, values in parse_qs(location.query).items()}
        assert params["response_type"] == "code"
        assert params["client_id"] == CLIENT_ID
        assert params["redirect_uri"] == f"{BASE}/login/oauth/oidc/callback"
        assert params["scope"] == "openid email profile"
        assert params["code_challenge_method"] == "S256"
        assert len(params["state"]) >= 43, "at least 256 random bits, base64"
        assert len(params["nonce"]) >= 22
        assert "client_secret" not in location.query
        assert response.headers["cache-control"] == "no-store"

    async def test_the_pkce_challenge_matches_the_stored_verifier(self, env):
        state, params = await begin(env, "oidc", await device_grant(env))
        pending = env.app.state.oauth.states._table[state]
        digest = hashlib.sha256(pending.verifier.encode()).digest()
        assert params["code_challenge"] == base64.urlsafe_b64encode(digest).decode().rstrip("=")
        assert pending.nonce == params["nonce"]
        assert 43 <= len(pending.verifier) <= 128

    async def test_every_start_gets_its_own_state_nonce_and_verifier(self, env):
        first, first_params = await begin(env, "oidc", await device_grant(env))
        second, second_params = await begin(env, "oidc", await device_grant(env))
        assert first != second
        assert first_params["nonce"] != second_params["nonce"]
        assert first_params["code_challenge"] != second_params["code_challenge"]

    async def test_the_state_cookie_is_locked_down(self, env):
        header = (await start(env, "oidc", "NOPE")).headers.get("set-cookie")
        assert header is None, "a rejected start sets no cookie"
        grant = await device_grant(env)
        response = await start(env, "oidc", grant["user_code"])
        set_cookie = response.headers["set-cookie"]
        assert set_cookie.startswith(f"{oauth.STATE_COOKIE}=")
        lowered = set_cookie.lower()
        assert "httponly" in lowered
        assert "samesite=lax" in lowered
        assert "path=/login/oauth/oidc/callback" in lowered
        assert "secure" not in lowered.replace("httponly", ""), "development runs over http"

    async def test_the_cookie_is_secure_in_production(self, settings, idp, config_dir):
        write_users(config_dir, USERS)
        async for instance in open_env(oauth_settings(settings, environment="production"), idp):
            grant = await device_grant(instance)
            response = await start(instance, "oidc", grant["user_code"])
            assert "secure" in response.headers["set-cookie"].lower()

    async def test_the_state_never_outlives_the_device_code(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        expires = env.app.state.devices.pending(grant["user_code"]).expires_at
        assert env.app.state.oauth.states._table[state].expires_at <= expires

    async def test_google_uses_its_discovery_document(self, env):
        state, params = await begin(env, "google", await device_grant(env))
        assert params["client_id"] == GOOGLE_CLIENT_ID
        assert params["scope"] == "openid email"
        assert params["nonce"]
        assert any(call["url"] == f"{GOOGLE}/.well-known/openid-configuration" for call in env.idp.calls)
        assert state

    async def test_github_is_plain_oauth2(self, env):
        grant = await device_grant(env)
        response = await start(env, "github", grant["user_code"])
        location = urlsplit(response.headers["location"])
        assert f"{location.scheme}://{location.netloc}{location.path}" == oauth.GITHUB_AUTHORIZE_URL
        params = {key: values[0] for key, values in parse_qs(location.query).items()}
        assert params["scope"] == "read:user user:email"
        assert params["redirect_uri"] == f"{BASE}/login/oauth/github/callback"
        assert params["code_challenge_method"] == "S256"
        assert "nonce" not in params
        assert env.idp.calls == [], "GitHub needs no discovery"

    async def test_discovery_is_cached(self, env):
        await begin(env, "oidc", await device_grant(env))
        await begin(env, "oidc", await device_grant(env))
        discovery = [call for call in env.idp.calls if call["url"].endswith("/.well-known/openid-configuration")]
        assert len(discovery) == 1

    async def test_discovery_expires(self, env):
        await begin(env, "oidc", await device_grant(env))
        env.app.state.oauth.clock = lambda: time.time() + oauth.DISCOVERY_TTL_SECONDS + 1
        await begin(env, "oidc", await device_grant(env))
        discovery = [call for call in env.idp.calls if call["url"].endswith("/.well-known/openid-configuration")]
        assert len(discovery) == 2

    async def test_a_discovery_document_for_another_issuer_is_refused(self, env):
        env.idp.discovery_issuer[ISSUER] = "https://evil.example"
        grant = await device_grant(env)
        response = await start(env, "oidc", grant["user_code"])
        assert response.status_code == 502
        assert "set-cookie" not in response.headers
        assert len(env.app.state.oauth.states) == 0

    async def test_an_unreachable_provider_is_a_friendly_page(self, env):
        def down(*args, **kwargs):
            raise OAuthError("cannot reach sso.corp.example")

        env.app.state.oauth.fetch = down
        grant = await device_grant(env)
        response = await start(env, "oidc", grant["user_code"])
        assert response.status_code == 502
        assert "Cannot reach" in response.text

    @pytest.mark.parametrize("provider", ["facebook", "../admin", "GOOGLE"])
    async def test_an_unknown_provider_is_a_404(self, env, provider):
        grant = await device_grant(env)
        response = await start(env, provider, grant["user_code"])
        assert response.status_code == 404

    async def test_a_provider_that_is_not_configured_is_a_404(self, client):
        grant = (await client.post("/auth/device")).json()
        for path in ("/login/oauth/google", "/login/oauth/github/callback"):
            response = await client.get(path, params={"code": grant["user_code"], "state": "x"})
            assert response.status_code == 404

    async def test_an_unknown_code_is_refused(self, env):
        response = await start(env, "oidc", "ZZZZ-ZZZZ")
        assert response.status_code == 400
        assert "unknown or has expired" in response.text
        assert len(env.app.state.oauth.states) == 0

    async def test_no_code_is_refused(self, env):
        assert (await env.client.get("/login/oauth/oidc")).status_code == 400

    async def test_a_code_already_used_is_refused(self, env):
        response, grant = await sign_in(env)
        assert response.status_code == 200
        again = await start(env, "oidc", grant["user_code"])
        assert again.status_code == 400
        assert "already been used" in again.text

    async def test_starts_are_rate_limited(self, settings, idp, config_dir):
        write_users(config_dir, USERS)
        async for instance in open_env(oauth_settings(replace(settings, oauth_start_attempts=2)), idp):
            grant = await device_grant(instance)
            statuses = [(await start(instance, "github", grant["user_code"])).status_code for _ in range(3)]
            assert statuses == [302, 302, 429]

    async def test_starts_have_their_own_budget_apart_from_failed_logins(self, settings, idp, config_dir):
        """Failed credentials (10 by default) must not block pressing a button, and
        pressing buttons must not eat the failed-credential budget."""
        write_users(config_dir, USERS)
        async for instance in open_env(oauth_settings(replace(settings, rate_limit_attempts=2)), idp):
            grant = await device_grant(instance)
            statuses = [(await start(instance, "github", grant["user_code"])).status_code for _ in range(5)]
            assert statuses == [302] * 5
            for _ in range(2):
                bad = await instance.client.post("/auth/token", headers={"X-Api-Key": "wrong-key"})
                assert bad.status_code == 401
            assert (await start(instance, "github", grant["user_code"])).status_code == 302


# -------------------------------------------------------------------- the callback


class TestCallbackState:
    async def test_the_happy_path_ends_with_a_token_that_loads_the_config(self, env):
        grant = await device_grant(env)
        state, params = await begin(env, "oidc", grant)
        assert (await device_status(env, grant))["error"] == "authorization_pending"

        page = await callback(env, "oidc", state)
        assert page.status_code == 200, page.text
        assert "Approve sign-in" in page.text, "the callback only asks"
        assert env.app.state.devices.pending(grant["user_code"]).subject is None, "nothing approved yet"

        response = await approve(env, page)
        assert response.status_code == 200, response.text
        assert "Signed in as ana.ruiz" in response.text
        assert "you can close this tab" in response.text.lower()
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["cache-control"] == "no-store"

        issued = await env.client.post("/auth/device/token", json={"device_code": grant["device_code"]})
        assert issued.status_code == 200
        assert issued.json()["subject"] == "ana.ruiz"
        config = await env.client.get(
            "/config/opencode.json", headers={"Authorization": f"Bearer {issued.json()['token']}"}
        )
        assert config.status_code == 200
        assert params["state"] == state

    async def test_the_code_goes_to_the_token_endpoint_with_secret_and_verifier(self, env):
        grant = await device_grant(env)
        state, params = await begin(env, "oidc", grant)
        await callback(env, "oidc", state)
        (token_call,) = env.idp.token_calls()
        form = token_call["form"]
        assert token_call["url"] == f"{ISSUER}/token"
        assert form["grant_type"] == "authorization_code"
        assert form["code"] == AUTH_CODE
        assert form["client_id"] == CLIENT_ID
        assert form["client_secret"] == CLIENT_SECRET
        assert form["redirect_uri"] == f"{BASE}/login/oauth/oidc/callback"
        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
        assert params["code_challenge"] == base64.urlsafe_b64encode(digest).decode().rstrip("=")

    async def test_a_state_works_once(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        assert (await callback(env, "oidc", state)).status_code == 200
        env.client.cookies.set(oauth.STATE_COOKIE, state, path="/login/oauth/oidc/callback")
        replay = await callback(env, "oidc", state)
        assert replay.status_code == 400
        assert "already used" in replay.text
        assert len(env.idp.token_calls()) == 1, "the replay never reached the provider"

    async def test_an_unknown_state(self, env):
        response = await callback(env, "oidc", "made-up-state")
        assert response.status_code == 400
        assert env.idp.token_calls() == []

    async def test_a_missing_state(self, env):
        response = await env.client.get("/login/oauth/oidc/callback", params={"code": AUTH_CODE})
        assert response.status_code == 400

    async def test_an_expired_state(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        env.app.state.oauth.clock = lambda: time.time() + 3600
        response = await callback(env, "oidc", state)
        assert response.status_code == 400
        assert env.idp.token_calls() == []
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_the_cookie_must_match(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        env.client.cookies.clear()
        env.client.cookies.set(oauth.STATE_COOKIE, "someone-elses-state", path="/login/oauth/oidc/callback")
        response = await callback(env, "oidc", state)
        assert response.status_code == 400
        assert "did not start in this browser" in response.text
        assert env.idp.token_calls() == []
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_no_cookie_at_all(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        env.client.cookies.clear()
        response = await callback(env, "oidc", state)
        assert response.status_code == 400
        assert "did not start in this browser" in response.text

    async def test_a_refused_attempt_burns_the_state(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        env.client.cookies.clear()
        await callback(env, "oidc", state)
        env.client.cookies.set(oauth.STATE_COOKIE, state, path="/login/oauth/oidc/callback")
        assert (await callback(env, "oidc", state)).status_code == 400

    async def test_the_state_is_bound_to_its_provider(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "google", grant)
        env.client.cookies.set(oauth.STATE_COOKIE, state, path="/login/oauth/oidc/callback")
        response = await callback(env, "oidc", state)
        assert response.status_code == 400
        assert "different provider" in response.text
        assert env.idp.token_calls() == []

    async def test_the_state_cookie_is_cleared(self, env):
        response, _ = await sign_in(env)
        assert "max-age=0" in response.headers["set-cookie"].lower()

    async def test_the_provider_can_report_an_error(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        response = await env.client.get(
            "/login/oauth/oidc/callback",
            params={"state": state, "error": "access_denied", "error_description": "<script>alert(1)</script>"},
        )
        assert response.status_code == 400
        assert "access_denied" in response.text
        assert "<script>" not in response.text
        assert "alert(1)" not in response.text
        assert env.idp.token_calls() == []

    async def test_the_error_code_cannot_inject_markup(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        response = await env.client.get(
            "/login/oauth/oidc/callback", params={"state": state, "error": '"><script>alert(1)</script>'}
        )
        assert "<script>" not in response.text

    async def test_no_authorization_code(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        response = await env.client.get("/login/oauth/oidc/callback", params={"state": state})
        assert response.status_code == 400
        assert env.idp.token_calls() == []

    async def test_a_code_that_expired_meanwhile(self, env):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        env.app.state.devices._by_device[grant["device_code"]].expires_at = time.time() - 1
        response = await callback(env, "oidc", state)
        assert response.status_code == 400
        assert env.idp.token_calls() == []

    async def test_callbacks_are_rate_limited(self, settings, idp, config_dir):
        write_users(config_dir, USERS)
        async for instance in open_env(oauth_settings(replace(settings, rate_limit_attempts=2)), idp):
            statuses = [(await callback(instance, "oidc", "nope")).status_code for _ in range(3)]
            assert statuses == [400, 400, 429]

    async def test_a_provider_failure_leaves_the_code_pending(self, env):
        env.idp.token_error = OAuthError("sso.corp.example answered HTTP 400")
        response, grant = await sign_in(env)
        assert response.status_code == 400
        assert "rejected the sign-in" in response.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"


class TestIdToken:
    @pytest.mark.parametrize(
        ("claims", "fragment"),
        [
            ({"iss": "https://evil.example"}, "unexpected issuer"),
            ({"iss": None}, "unexpected issuer"),
            ({"aud": "someone-elses-client"}, "different client"),
            ({"aud": ["other", "another"]}, "different client"),
            ({"aud": [CLIENT_ID, "other"]}, "different client"),
            ({"aud": [CLIENT_ID, "other"], "azp": "other"}, "different client"),
            ({"aud": None}, "different client"),
            ({"exp": int(time.time()) - 10}, "expired"),
            ({"exp": None}, "expired"),
            ({"iat": int(time.time()) + 3600}, "issue time"),
            ({"iat": int(time.time()) - 7200}, "issue time"),
            ({"iat": None}, "issue time"),
            ({"nonce": "another-signins-nonce"}, "does not belong"),
            ({"nonce": None}, "does not belong"),
            ({"sub": None}, "no subject"),
        ],
    )
    async def test_bad_claims_are_refused(self, env, claims, fragment):
        env.idp.claims = claims
        response, grant = await sign_in(env)
        assert response.status_code == 400
        assert fragment in response.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_several_audiences_are_fine_with_the_right_azp(self, env):
        env.idp.claims = {"aud": [CLIENT_ID, "other"], "azp": CLIENT_ID}
        response, _ = await sign_in(env)
        assert response.status_code == 200

    async def test_a_response_without_an_id_token(self, env):
        env.idp._id_token_response = lambda issuer, form: {"access_token": "x"}
        response, _ = await sign_in(env)
        assert response.status_code == 400
        assert "malformed id_token" in response.text

    async def test_an_error_in_the_token_response(self, env):
        env.idp._id_token_response = lambda issuer, form: {"error": "invalid_grant"}
        response, _ = await sign_in(env)
        assert response.status_code == 400
        assert "rejected the sign-in" in response.text

    async def test_google_accepts_its_schemeless_issuer(self, env):
        env.idp.claims = {"iss": "accounts.google.com"}
        env.idp.email = "ana@corp.example"
        response, grant = await sign_in(env, "google")
        assert response.status_code == 200, response.text
        assert (await device_status(env, grant))["subject"] == "ana.ruiz"

    def test_the_claims_check_in_isolation(self):
        now = 1_000_000
        good = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "u", "iat": now - 1, "exp": now + 60, "nonce": "n"}
        check_claims(good, issuers=(ISSUER,), client_id=CLIENT_ID, nonce="n", now=now)
        with pytest.raises(OAuthError):
            check_claims({**good, "exp": now}, issuers=(ISSUER,), client_id=CLIENT_ID, nonce="n", now=now)
        with pytest.raises(OAuthError):
            check_claims({**good, "exp": True}, issuers=(ISSUER,), client_id=CLIENT_ID, nonce="n", now=now)

    def test_a_malformed_token(self):
        for token in (None, "", "a.b", "a.%%%.c", f"a.{base64.urlsafe_b64encode(b'[1]').decode()}.c"):
            with pytest.raises(OAuthError):
                oauth.decode_id_token(token)

    async def test_basic_auth_when_the_issuer_takes_nothing_else(self, env):
        env.idp.methods = ["client_secret_basic"]
        response, _ = await sign_in(env)
        assert response.status_code == 200
        (call,) = env.idp.token_calls()
        assert call["headers"]["Authorization"].startswith("Basic ")
        assert "client_secret" not in call["form"] and "client_id" not in call["form"]
        decoded = base64.b64decode(call["headers"]["Authorization"][6:]).decode()
        assert decoded == f"{CLIENT_ID}:{CLIENT_SECRET}"

    async def test_the_secret_goes_in_the_body_when_post_is_offered(self, env):
        env.idp.methods = ["client_secret_basic", "client_secret_post"]
        await sign_in(env)
        (call,) = env.idp.token_calls()
        assert "Authorization" not in call["headers"]
        assert call["form"]["client_secret"] == CLIENT_SECRET


# ------------------------------------------------------------------ linking users


class TestLinking:
    async def test_a_subject_match(self, env):
        env.idp.subject, env.idp.email = "sub-ana", None
        response, grant = await sign_in(env)
        assert response.status_code == 200
        assert (await device_status(env, grant))["subject"] == "ana.ruiz"

    async def test_a_verified_email_match(self, env):
        env.idp.subject, env.idp.email = "sub-new", "Bob@Corp.Example"
        response, grant = await sign_in(env)
        assert response.status_code == 200
        assert "Signed in as bob" in response.text
        assert (await device_status(env, grant))["subject"] == "bob"

    async def test_an_unverified_email_never_matches(self, env):
        env.idp.subject, env.idp.email, env.idp.email_verified = "sub-new", "bob@corp.example", False
        response, grant = await sign_in(env)
        assert response.status_code == 403
        assert "not linked" in response.text
        assert "bob@corp.example" not in response.text, "an unverified address is not an identity"
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    @pytest.mark.parametrize("verified", [None, "true", 1])
    async def test_only_a_boolean_true_counts_as_verified(self, env, verified):
        env.idp.subject, env.idp.email, env.idp.email_verified = "sub-new", "bob@corp.example", verified
        response, _ = await sign_in(env)
        assert response.status_code == 403

    async def test_the_subject_wins_over_the_email(self, env):
        # sub-ana belongs to ana.ruiz; the email belongs to bob.
        env.idp.subject, env.idp.email = "sub-ana", "bob@corp.example"
        response, grant = await sign_in(env)
        assert response.status_code == 200
        assert (await device_status(env, grant))["subject"] == "ana.ruiz"

    async def test_an_unlinked_identity_gets_the_strings_to_give_it(self, env):
        env.idp.subject, env.idp.email = "sub-stranger", "Stranger@Corp.Example"
        response, grant = await sign_in(env)
        assert response.status_code == 403
        assert "oidc:sub-stranger" in response.text
        assert "oidc:email:stranger@corp.example" in response.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_the_unlinked_page_never_lists_accounts(self, env):
        env.idp.subject, env.idp.email = "sub-stranger", "stranger@corp.example"
        response, _ = await sign_in(env)
        for name in ("ana.ruiz", "bob", "ex.employee", "ci-runner"):
            assert name not in response.text

    async def test_a_disabled_account_cannot_sign_in(self, env):
        env.idp.subject, env.idp.email = "sub-ex", None
        response, grant = await sign_in(env)
        assert response.status_code == 403
        assert "disabled" in response.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_an_identity_of_another_provider_does_not_match(self, env):
        # `oidc:sub-ana` is linked; the same subject at Google is somebody else.
        env.idp.subject, env.idp.email = "sub-ana", None
        response, _ = await sign_in(env, "google")
        assert response.status_code == 403
        assert "google:sub-ana" in response.text

    async def test_a_subject_that_looks_like_an_email_marker_is_never_an_identity(self, env):
        env.idp.subject, env.idp.email = "email:bob@corp.example", None
        response, _ = await sign_in(env)
        assert response.status_code == 403
        assert "Signed in" not in response.text

    async def test_an_account_removed_after_sign_in_cannot_collect_the_token(self, env, config_dir):
        response, grant = await sign_in(env)
        assert response.status_code == 200
        write_users(config_dir, [{"name": "bob"}])
        assert (await device_status(env, grant))["error"] == "access_denied"

    async def test_a_broken_user_database_is_a_server_error_not_a_denial(self, env, config_dir):
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        (config_dir / "users.json").write_text("{ broken", encoding="utf-8")
        env.app.state.users.reload(force=True)
        env.app.state.users._users = {}
        response = await callback(env, "oidc", state)
        assert response.status_code == 503
        assert "unavailable" in response.text


class TestGitHub:
    async def test_a_numeric_id_match(self, env):
        env.idp.github_emails = []
        response, grant = await sign_in(env, "github")
        assert response.status_code == 200
        assert (await device_status(env, grant))["subject"] == "ana.ruiz"

    async def test_the_token_request_carries_the_secret_and_verifier(self, env):
        grant = await device_grant(env)
        state, params = await begin(env, "github", grant)
        await callback(env, "github", state)
        (call,) = env.idp.token_calls()
        assert call["url"] == oauth.GITHUB_TOKEN_URL
        assert call["form"]["client_secret"] == GITHUB_CLIENT_SECRET
        assert call["form"]["client_id"] == GITHUB_CLIENT_ID
        digest = hashlib.sha256(call["form"]["code_verifier"].encode()).digest()
        assert params["code_challenge"] == base64.urlsafe_b64encode(digest).decode().rstrip("=")

    async def test_a_verified_email_matches(self, env):
        env.idp.github_id = 999
        env.idp.github_emails = [
            {"email": "other@corp.example", "primary": False, "verified": False},
            {"email": "Bob@Corp.Example", "primary": False, "verified": True},
        ]
        response, grant = await sign_in(env, "github")
        assert response.status_code == 200
        assert (await device_status(env, grant))["subject"] == "bob"

    async def test_an_unverified_email_never_matches(self, env):
        env.idp.github_id = 999
        env.idp.github_emails = [{"email": "bob@corp.example", "primary": True, "verified": False}]
        response, _ = await sign_in(env, "github")
        assert response.status_code == 403
        assert "github:999" in response.text
        assert "bob@corp.example" not in response.text

    async def test_the_unlinked_page_lists_only_verified_emails(self, env):
        env.idp.github_id = 999
        env.idp.github_emails = [
            {"email": "no@corp.example", "primary": False, "verified": False},
            {"email": "Yes@Corp.Example", "primary": True, "verified": True},
        ]
        response, _ = await sign_in(env, "github")
        assert "github:999" in response.text
        assert "github:email:yes@corp.example" in response.text
        assert "no@corp.example" not in response.text

    async def test_the_subject_wins_over_the_email(self, env):
        env.idp.github_emails = [{"email": "bob@corp.example", "primary": True, "verified": True}]
        response, grant = await sign_in(env, "github")
        assert response.status_code == 200
        assert (await device_status(env, grant))["subject"] == "ana.ruiz"

    async def test_the_api_is_called_with_the_access_token_only(self, env):
        await sign_in(env, "github")
        urls = [call["url"] for call in env.idp.calls]
        assert oauth.GITHUB_USER_URL in urls and oauth.GITHUB_EMAILS_URL in urls
        assert all(GITHUB_TOKEN not in json.dumps(call["form"] or {}) for call in env.idp.calls)

    async def test_a_response_without_an_access_token(self, env):
        original = env.idp.__call__

        def no_token(method, url, **kwargs):
            if url == oauth.GITHUB_TOKEN_URL:
                return {"error": "bad_verification_code"}
            return original(method, url, **kwargs)

        env.app.state.oauth.fetch = no_token
        response, grant = await sign_in(env, "github")
        assert response.status_code == 400
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_a_user_without_a_numeric_id_is_refused(self, env):
        env.idp.github_id = "583231"
        response, _ = await sign_in(env, "github")
        assert response.status_code == 400


# ------------------------------------------------------------------------- units


class TestUnits:
    def test_identity_candidates_put_the_subject_first(self):
        identity = Identity("oidc", "abc", ("a@b.c", "d@e.f"))
        assert identity.candidates() == ["oidc:abc", "oidc:email:a@b.c", "oidc:email:d@e.f"]

    def test_unusable_values_are_left_out(self):
        identity = Identity("oidc", "has space", ("not-an-address",))
        assert identity.candidates() == []

    def test_states_are_single_use_and_expire(self):
        states = AuthStates()
        pending = PendingAuth("oidc", "ABCDEFGH", "v", "n", expires_at=100)
        state = states.add(pending, now=10)
        assert states.pop(state, now=50) == pending
        assert states.pop(state, now=50) is None
        late = states.add(pending, now=10)
        assert states.pop(late, now=100) is None

    def test_states_are_bounded(self):
        states = AuthStates(max_pending=2)
        pending = PendingAuth("oidc", "ABCDEFGH", "v", "n", expires_at=100)
        states.add(pending, now=10)
        states.add(pending, now=10)
        with pytest.raises(OAuthError):
            states.add(pending, now=10)
        states.add(pending, now=200)  # the others expired

    def test_states_are_unguessable(self):
        states = AuthStates()
        pending = PendingAuth("oidc", "ABCDEFGH", "v", "n", expires_at=100)
        seen = {states.add(pending, now=10) for _ in range(50)}
        assert len(seen) == 50 and all(len(state) >= 43 for state in seen)


# ------------------------------------------------------------------------ secrets


class TestNoSecretsLeak:
    async def test_logs_and_pages_never_carry_secrets(self, env, caplog):
        caplog.set_level(logging.DEBUG)
        env.idp.token_error = OAuthError("sso.corp.example answered HTTP 400")
        grant = await device_grant(env)
        state, _ = await begin(env, "oidc", grant)
        failed = await callback(env, "oidc", state)
        env.idp.token_error = None
        good, _ = await sign_in(env)
        env.idp.subject, env.idp.email = "sub-stranger", None
        unlinked, _ = await sign_in(env)
        # The test client's own httpx logger prints request URLs: not the server's log.
        server_log = "\n".join(
            record.getMessage() for record in caplog.records if record.name.startswith("opencode_config_server")
        )
        assert server_log, "the flow logs something"
        everything = server_log + failed.text + good.text + unlinked.text
        for secret in (CLIENT_SECRET, GOOGLE_CLIENT_SECRET, GITHUB_CLIENT_SECRET, AUTH_CODE, state, GITHUB_TOKEN):
            assert secret not in everything
        assert "not-a-real-signature" not in everything

    async def test_the_real_client_never_puts_a_secret_in_an_error(self, monkeypatch):
        def explode(*args, **kwargs):
            raise OSError("connection refused for https://sso.corp.example/token?code=SECRETCODE")

        monkeypatch.setattr(oauth._OPENER, "open", explode)
        with pytest.raises(OAuthError) as raised:
            oauth.fetch_json("POST", f"{ISSUER}/token?code=SECRETCODE", form={"client_secret": "SECRET"})
        assert "SECRET" not in str(raised.value)
        assert "sso.corp.example" in str(raised.value)


# ------------------------------------------------- device-code phishing: the start


class TestStartOnlyFromTheLoginPage:
    """`…/login/oauth/github?code=<attacker's code>` as a link on another site must
    not get a signed-in victim to approve the attacker's login."""

    async def test_the_login_page_sets_a_strict_cookie_and_arms_the_buttons(self, env):
        page = await env.client.get("/login?code=ABCD-EFGH")
        cookie = page.headers["set-cookie"]
        lowered = cookie.lower()
        value = re.search(r'data-login="([^"]+)"', page.text).group(1)
        assert cookie.startswith(f"{oauth.LOGIN_COOKIE}={value}")
        assert "httponly" in lowered and "samesite=strict" in lowered
        assert "path=/login;" in lowered or lowered.endswith("path=/login")
        assert "secure" not in lowered.replace("httponly", ""), "development runs over http"
        assert len(value) >= 32

    async def test_the_cookie_is_secure_in_production(self, settings, idp, config_dir):
        write_users(config_dir, USERS)
        async for instance in open_env(oauth_settings(settings, environment="production"), idp):
            page = await instance.client.get("/login")
            assert "secure" in page.headers["set-cookie"].lower()

    async def test_a_second_visit_keeps_the_value_so_other_tabs_still_work(self, env):
        first = await login_page_value(env)
        second = await login_page_value(env)
        assert first == second

    async def test_no_provider_no_cookie(self, client):
        page = await client.get("/login")
        assert "set-cookie" not in page.headers

    async def test_the_page_buttons_work(self, env):
        grant = await device_grant(env)
        response = await start(env, "github", grant["user_code"])
        assert response.status_code == 302

    async def test_a_link_without_the_login_value_is_refused(self, env):
        grant = await device_grant(env)
        await login_page_value(env)  # the victim has the cookie…
        response = await env.client.get("/login/oauth/github", params={"code": grant["user_code"]})
        assert response.status_code == 400  # …but a link cannot supply the value
        assert "set-cookie" not in response.headers
        assert len(env.app.state.oauth.states) == 0
        assert env.idp.calls == []

    async def test_a_value_without_the_cookie_is_refused(self, env):
        grant = await device_grant(env)
        value = await login_page_value(env)
        env.client.cookies.clear()
        response = await env.client.get(
            "/login/oauth/github", params={"code": grant["user_code"], "login": value}
        )
        assert response.status_code == 400
        assert len(env.app.state.oauth.states) == 0

    async def test_the_attackers_own_value_does_not_match_the_victims_cookie(self, env):
        attacker = httpx.AsyncClient(transport=httpx.ASGITransport(app=env.app), base_url=BASE)
        async with attacker:
            attackers_value = re.search(r'data-login="([^"]+)"', (await attacker.get("/login")).text).group(1)
            grant = await device_grant(env)
            await login_page_value(env)  # the victim visited the login page once
            response = await env.client.get(
                "/login/oauth/github", params={"code": grant["user_code"], "login": attackers_value}
            )
        assert response.status_code == 400
        assert len(env.app.state.oauth.states) == 0
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    @pytest.mark.parametrize("site", ["cross-site", "same-site", "none"])
    async def test_a_request_the_browser_calls_cross_site_is_refused(self, env, site):
        grant = await device_grant(env)
        value = await login_page_value(env)
        response = await env.client.get(
            "/login/oauth/github",
            params={"code": grant["user_code"], "login": value},
            headers={"Sec-Fetch-Site": site},
        )
        assert response.status_code == 400
        assert len(env.app.state.oauth.states) == 0

    async def test_same_origin_is_accepted_and_a_missing_header_is_judged_by_the_cookies(self, env):
        grant = await device_grant(env)
        value = await login_page_value(env)
        same = await env.client.get(
            "/login/oauth/github",
            params={"code": grant["user_code"], "login": value},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert same.status_code == 302
        bare = await env.client.get("/login/oauth/github", params={"code": grant["user_code"], "login": value})
        assert bare.status_code == 302

    async def test_the_refusal_is_a_page_that_says_what_to_do(self, env):
        grant = await device_grant(env)
        response = await env.client.get("/login/oauth/github", params={"code": grant["user_code"]})
        assert "login page" in response.text
        assert grant["user_code"] not in response.text

    async def test_the_attack_end_to_end_leaves_the_code_unapproved(self, env):
        """Victim (linked account, cookies, already signed in at the provider)
        follows a link carrying the attacker's device code."""
        attackers_grant = await device_grant(env)
        await login_page_value(env)
        response = await env.client.get(
            "/login/oauth/oidc",
            params={"code": attackers_grant["user_code"]},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert response.status_code == 400
        assert (await device_status(env, attackers_grant))["error"] == "authorization_pending"


# ------------------------------------------------- device-code phishing: the click


class TestConfirmation:
    async def test_the_callback_asks_and_does_not_approve(self, env):
        response, grant = await sign_in(env, press=False)
        assert response.status_code == 200
        assert "Approve sign-in" in response.text
        assert "Signed in as" not in response.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_the_page_shows_who_and_which_code(self, env):
        response, grant = await sign_in(env, press=False)
        assert "as ana.ruiz" in response.text
        assert grant["user_code"] in response.text, "formatted like the terminal prints it: ABCD-EFGH"
        assert "terminal shows this same code" in response.text
        assert '<form method="post" action="/login/oauth/confirm">' in response.text

    async def test_the_policy_lets_the_form_post_to_us_and_nowhere_else(self, env):
        asking, _ = await sign_in(env, press=False)
        policy = asking.headers["content-security-policy"]
        assert "form-action 'self'" in policy
        assert "default-src 'none'" in policy and "script-src" not in policy
        refused = await callback(env, "oidc", "made-up")
        assert "form-action 'none'" in refused.headers["content-security-policy"]

    async def test_everything_on_the_page_is_escaped(self, env, config_dir):
        write_users(config_dir, [{"name": '<img src=x onerror="alert(1)">', "identities": ["oidc:sub-ana"]}])
        response, _ = await sign_in(env, press=False)
        assert "<img" not in response.text
        assert "&lt;img" in response.text

    async def test_the_confirmation_cookie_is_locked_down(self, env):
        response, _ = await sign_in(env, press=False)
        cookies = response.headers.get_list("set-cookie")
        confirm = next(item for item in cookies if item.startswith(f"{oauth.CONFIRM_COOKIE}="))
        lowered = confirm.lower()
        assert "httponly" in lowered and "samesite=strict" in lowered
        assert "path=/login/oauth/confirm" in lowered
        assert "max-age=120" in lowered

    async def test_pressing_approve_approves_exactly_once(self, env):
        page, grant = await sign_in(env, press=False)
        first = await approve(env, page)
        assert first.status_code == 200
        assert "Signed in as ana.ruiz" in first.text
        issued = await env.client.post("/auth/device/token", json={"device_code": grant["device_code"]})
        assert issued.json()["subject"] == "ana.ruiz"
        again = await approve(env, page)
        assert again.status_code == 400
        assert "already used" in again.text

    async def test_a_replay_cannot_approve_a_second_code(self, env):
        page, _ = await sign_in(env, press=False)
        await approve(env, page)
        other = await device_grant(env)
        replay = await approve(env, page)
        assert replay.status_code == 400
        assert (await device_status(env, other))["error"] == "authorization_pending"

    async def test_the_cookie_must_match(self, env):
        page, grant = await sign_in(env, press=False)
        env.client.cookies.clear()
        refused = await approve(env, page)
        assert refused.status_code == 400
        assert "did not start in this browser" in refused.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_somebody_elses_cookie_does_not_work(self, env):
        page, grant = await sign_in(env, press=False)
        env.client.cookies.clear()
        env.client.cookies.set(oauth.CONFIRM_COOKIE, "another-browsers-binder", path="/login/oauth/confirm")
        assert (await approve(env, page)).status_code == 400
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_a_refused_attempt_burns_the_token(self, env):
        page, grant = await sign_in(env, press=False)
        binder = env.client.cookies.get(oauth.CONFIRM_COOKIE, path="/login/oauth/confirm")
        env.client.cookies.clear()
        await approve(env, page)
        env.client.cookies.set(oauth.CONFIRM_COOKIE, binder, path="/login/oauth/confirm")
        assert (await approve(env, page)).status_code == 400
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_an_unknown_or_missing_token(self, env):
        await sign_in(env, press=False)
        for data in ({"token": "made-up"}, {}):
            refused = await env.client.post("/login/oauth/confirm", data=data)
            assert refused.status_code == 400

    async def test_it_expires_after_two_minutes(self, env, monkeypatch):
        monkeypatch.setattr(oauth, "CONFIRM_TTL_SECONDS", 0)
        page, grant = await sign_in(env, press=False)
        refused = await approve(env, page)
        assert refused.status_code == 400
        assert "expired" in refused.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_the_window_is_short_and_never_outlives_the_device_code(self, env):
        assert oauth.CONFIRM_TTL_SECONDS <= 120
        page, grant = await sign_in(env, press=False)
        (entry,) = env.app.state.oauth.confirmations._table.values()
        expires = env.app.state.devices.pending(grant["user_code"]).expires_at
        assert entry.expires_at <= expires
        assert entry.expires_at <= time.time() + oauth.CONFIRM_TTL_SECONDS + 1

    async def test_a_late_press_after_the_device_code_expired(self, env):
        page, grant = await sign_in(env, press=False)
        env.app.state.devices._by_device[grant["device_code"]].expires_at = time.time() - 1
        refused = await approve(env, page)
        assert refused.status_code == 400
        assert "unknown or has expired" in refused.text

    async def test_the_account_is_checked_again_at_the_click(self, env, config_dir):
        page, grant = await sign_in(env, press=False)
        write_users(config_dir, [{**USERS[0], "disabled": True}])
        env.app.state.users.reload(force=True)
        refused = await approve(env, page)
        assert refused.status_code == 403
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_an_account_deleted_meanwhile_cannot_approve(self, env, config_dir):
        page, grant = await sign_in(env, press=False)
        write_users(config_dir, [USERS[1]])
        env.app.state.users.reload(force=True)
        assert (await approve(env, page)).status_code == 403
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    @pytest.mark.parametrize("site", ["cross-site", "same-site", "none"])
    async def test_a_cross_site_post_is_refused(self, env, site):
        page, grant = await sign_in(env, press=False)
        refused = await approve(env, page, **{"Sec-Fetch-Site": site})
        assert refused.status_code == 400
        assert (await device_status(env, grant))["error"] == "authorization_pending"

    async def test_a_same_origin_post_is_accepted(self, env):
        page, grant = await sign_in(env, press=False)
        accepted = await approve(env, page, **{"Sec-Fetch-Site": "same-origin"})
        assert accepted.status_code == 200
        assert (await device_status(env, grant))["subject"] == "ana.ruiz"

    async def test_the_route_is_post_only(self, env):
        assert (await env.client.get("/login/oauth/confirm")).status_code in (404, 405)

    async def test_an_oversized_body_is_refused(self, env):
        refused = await env.client.post("/login/oauth/confirm", data={"token": "x" * 5000})
        assert refused.status_code == 400

    async def test_confirmations_are_rate_limited(self, settings, idp, config_dir):
        write_users(config_dir, USERS)
        async for instance in open_env(oauth_settings(replace(settings, rate_limit_attempts=2)), idp):
            statuses = [
                (await instance.client.post("/login/oauth/confirm", data={"token": "nope"})).status_code
                for _ in range(3)
            ]
            assert statuses == [400, 400, 429]

    async def test_the_unlinked_and_disabled_paths_never_offer_to_approve(self, env):
        env.idp.subject, env.idp.email = "sub-stranger", None
        unlinked, _ = await sign_in(env, press=False)
        assert unlinked.status_code == 403 and "Approve sign-in" not in unlinked.text
        env.idp.subject = "sub-ex"
        disabled, _ = await sign_in(env, press=False)
        assert disabled.status_code == 403 and "Approve sign-in" not in disabled.text

    async def test_pending_confirmations_are_bounded(self, env):
        env.app.state.oauth.confirmations._max_pending = 1
        await sign_in(env, press=False)
        full, _ = await sign_in(env, press=False)
        assert full.status_code == 503

    async def test_github_goes_through_the_same_click(self, env):
        page, grant = await sign_in(env, "github", press=False)
        assert "Approve sign-in" in page.text
        assert (await device_status(env, grant))["error"] == "authorization_pending"
        assert (await approve(env, page)).status_code == 200
        assert (await device_status(env, grant))["subject"] == "ana.ruiz"


# ------------------------------------------------------------ Google hosted domain


class TestGoogleHostedDomain:
    async def open(self, settings, idp, config_dir, domain="Corp.Example"):
        write_users(config_dir, USERS)
        return open_env(oauth_settings(settings, google_hosted_domain=domain), idp)

    async def test_the_hint_is_sent_when_configured(self, settings, idp, config_dir):
        async for instance in await self.open(settings, idp, config_dir):
            _, params = await begin(instance, "google", await device_grant(instance))
            assert params["hd"] == "corp.example"

    async def test_no_hint_otherwise(self, env):
        _, params = await begin(env, "google", await device_grant(env))
        assert "hd" not in params

    async def test_the_hint_is_not_sent_to_other_providers(self, settings, idp, config_dir):
        async for instance in await self.open(settings, idp, config_dir):
            _, params = await begin(instance, "oidc", await device_grant(instance))
            assert "hd" not in params

    async def test_a_matching_hd_claim_signs_in(self, settings, idp, config_dir):
        async for instance in await self.open(settings, idp, config_dir):
            instance.idp.claims = {"hd": "CORP.example"}
            response, grant = await sign_in(instance, "google")
            assert response.status_code == 200, response.text
            assert (await device_status(instance, grant))["subject"] == "ana.ruiz"

    @pytest.mark.parametrize("claims", [{"hd": "evil.example"}, {"hd": None}, {"hd": 42}, {"hd": ""}])
    async def test_another_or_no_domain_is_refused(self, settings, idp, config_dir, claims):
        async for instance in await self.open(settings, idp, config_dir):
            instance.idp.claims = claims
            response, grant = await sign_in(instance, "google")
            assert response.status_code == 400
            assert "not in the corp.example domain" in response.text
            assert (await device_status(instance, grant))["error"] == "authorization_pending"

    async def test_a_gmail_account_has_no_hd_and_is_refused(self, settings, idp, config_dir):
        async for instance in await self.open(settings, idp, config_dir):
            instance.idp.email = "ana@gmail.com"
            response, _ = await sign_in(instance, "google")
            assert response.status_code == 400

    async def test_without_the_setting_any_domain_still_works(self, env):
        env.idp.claims = {"hd": "evil.example"}
        response, _ = await sign_in(env, "google")
        assert response.status_code == 200

    async def test_the_domain_is_validated(self, tmp_path):
        for bad in ("https://corp.example", "corp", "corp.example/x", "*.corp.example", "a b.example"):
            with pytest.raises(settings_module.SettingsError, match="OCS_GOOGLE_HOSTED_DOMAIN"):
                settings_module.load(
                    base_url=BASE, config_dir=tmp_path, session_secret=SECRET, google_hosted_domain=bad
                )
        ok = settings_module.load(
            base_url=BASE, config_dir=tmp_path, session_secret=SECRET, google_hosted_domain="sub.corp-x.example"
        )
        assert ok.google_hosted_domain == "sub.corp-x.example"


# ------------------------------------------------------------- email linking switch


class TestEmailLinkingSwitch:
    def test_on_by_default_and_read_from_the_environment(self, tmp_path, monkeypatch):
        defaults = settings_module.load(base_url=BASE, config_dir=tmp_path, session_secret=SECRET)
        assert defaults.google_email_linking and defaults.github_email_linking and defaults.oidc_email_linking
        monkeypatch.setenv("OCS_GOOGLE_EMAIL_LINKING", "false")
        monkeypatch.setenv("OCS_GITHUB_EMAIL_LINKING", "0")
        monkeypatch.setenv("OCS_OIDC_EMAIL_LINKING", "no")
        off = settings_module.load(base_url=BASE, config_dir=tmp_path, session_secret=SECRET)
        assert not (off.google_email_linking or off.github_email_linking or off.oidc_email_linking)

    async def with_off(self, settings, idp, config_dir, **off):
        write_users(config_dir, USERS)
        return open_env(oauth_settings(settings, **off), idp)

    async def test_oidc_email_does_not_match_when_off(self, settings, idp, config_dir):
        async for instance in await self.with_off(settings, idp, config_dir, oidc_email_linking=False):
            instance.idp.subject, instance.idp.email = "sub-new", "bob@corp.example"
            response, grant = await sign_in(instance)
            assert response.status_code == 403
            assert "oidc:sub-new" in response.text
            assert "bob@corp.example" not in response.text, "no email identity is offered either"
            assert (await device_status(instance, grant))["error"] == "authorization_pending"

    async def test_oidc_subject_still_matches_when_off(self, settings, idp, config_dir):
        async for instance in await self.with_off(settings, idp, config_dir, oidc_email_linking=False):
            instance.idp.subject = "sub-ana"
            response, grant = await sign_in(instance)
            assert response.status_code == 200
            assert (await device_status(instance, grant))["subject"] == "ana.ruiz"

    async def test_google_email_does_not_match_when_off(self, settings, idp, config_dir):
        async for instance in await self.with_off(settings, idp, config_dir, google_email_linking=False):
            response, _ = await sign_in(instance, "google")  # ana is linked by email only
            assert response.status_code == 403
            assert "google:sub-ana" in response.text and "ana@corp.example" not in response.text

    async def test_github_does_not_ask_for_or_read_emails_when_off(self, settings, idp, config_dir):
        async for instance in await self.with_off(settings, idp, config_dir, github_email_linking=False):
            _, params = await begin(instance, "github", await device_grant(instance))
            assert params["scope"] == "read:user"
            response, grant = await sign_in(instance, "github")  # numeric id 583231 is linked
            assert response.status_code == 200
            assert (await device_status(instance, grant))["subject"] == "ana.ruiz"
            assert all(call["url"] != oauth.GITHUB_EMAILS_URL for call in instance.idp.calls)

    async def test_github_email_does_not_match_when_off(self, settings, idp, config_dir):
        async for instance in await self.with_off(settings, idp, config_dir, github_email_linking=False):
            instance.idp.github_id = 999
            instance.idp.github_emails = [{"email": "bob@corp.example", "primary": True, "verified": True}]
            response, _ = await sign_in(instance, "github")
            assert response.status_code == 403
            assert "github:999" in response.text

    async def test_each_provider_has_its_own_switch(self, settings, idp, config_dir):
        async for instance in await self.with_off(settings, idp, config_dir, google_email_linking=False):
            instance.idp.subject, instance.idp.email = "sub-new", "bob@corp.example"
            response, _ = await sign_in(instance, "oidc")
            assert response.status_code == 200, "only Google was switched off"


# ------------------------------------------------------------- X-Forwarded-For hops


class TestClientAddress:
    """The per-IP rate limit is only worth anything if clients cannot pick their own bucket."""

    async def failures(self, settings, headers_for, *, config_dir, **extra):
        write_users(config_dir, USERS)
        config = replace(settings, rate_limit_attempts=2, **extra)
        statuses = []
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(config)), base_url=BASE) as client:
            for index in range(3):
                response = await client.post(
                    "/auth/token", headers={"X-Api-Key": "wrong-key", **headers_for(index)}
                )
                statuses.append(response.status_code)
        return statuses

    async def test_the_left_most_entry_is_ignored(self, settings, config_dir):
        """A client prepending a fresh address on every request stays in one bucket."""
        statuses = await self.failures(
            settings,
            lambda index: {"X-Forwarded-For": f"10.9.8.{index}, 203.0.113.7"},
            config_dir=config_dir,
            trust_proxy=True,
        )
        assert statuses == [401, 401, 429]

    async def test_different_real_clients_have_their_own_buckets(self, settings, config_dir):
        statuses = await self.failures(
            settings,
            lambda index: {"X-Forwarded-For": f"10.9.8.7, 203.0.113.{index}"},
            config_dir=config_dir,
            trust_proxy=True,
        )
        assert statuses == [401, 401, 401]

    async def test_hops_select_the_nth_entry_from_the_right(self, settings, config_dir):
        # Two proxies of ours: the client is the second from the right.
        pinned = await self.failures(
            settings,
            lambda index: {"X-Forwarded-For": f"198.51.100.{index}, 203.0.113.7, 10.0.0.1"},
            config_dir=config_dir,
            trust_proxy=True,
            trusted_proxy_hops=2,
        )
        assert pinned == [401, 401, 429]
        varying = await self.failures(
            settings,
            lambda index: {"X-Forwarded-For": f"203.0.113.{index}, 10.0.0.1"},
            config_dir=config_dir,
            trust_proxy=True,
            trusted_proxy_hops=2,
        )
        assert varying == [401, 401, 401]

    async def test_fewer_entries_than_hops_falls_back_to_the_peer(self, settings, config_dir):
        statuses = await self.failures(
            settings,
            lambda index: {"X-Forwarded-For": f"203.0.113.{index}"},
            config_dir=config_dir,
            trust_proxy=True,
            trusted_proxy_hops=2,
        )
        assert statuses == [401, 401, 429], "an unreliable header gives the client no bucket of its own"

    async def test_repeated_header_lines_count_as_one_list(self, settings, config_dir):
        write_users(config_dir, USERS)
        config = replace(settings, rate_limit_attempts=2, trust_proxy=True)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(config)), base_url=BASE) as client:
            statuses = []
            for index in range(3):
                headers = httpx.Headers(
                    [
                        ("X-Api-Key", "wrong-key"),
                        ("X-Forwarded-For", f"10.0.0.{index}"),
                        ("X-Forwarded-For", "203.0.113.7"),
                    ]
                )
                statuses.append((await client.post("/auth/token", headers=headers)).status_code)
        assert statuses == [401, 401, 429]

    async def test_without_trust_the_header_means_nothing(self, settings, config_dir):
        statuses = await self.failures(
            settings,
            lambda index: {"X-Forwarded-For": f"203.0.113.{index}"},
            config_dir=config_dir,
        )
        assert statuses == [401, 401, 429]

    def test_the_hop_count_and_start_budget_are_validated(self, tmp_path, monkeypatch):
        for override in ({"trusted_proxy_hops": 0}, {"oauth_start_attempts": 0}):
            with pytest.raises(settings_module.SettingsError):
                settings_module.load(base_url=BASE, config_dir=tmp_path, session_secret=SECRET, **override)
        monkeypatch.setenv("OCS_TRUSTED_PROXY_HOPS", "3")
        monkeypatch.setenv("OCS_OAUTH_START_ATTEMPTS", "7")
        loaded = settings_module.load(base_url=BASE, config_dir=tmp_path, session_secret=SECRET)
        assert (loaded.trusted_proxy_hops, loaded.oauth_start_attempts) == (3, 7)
        assert settings_module.load(base_url=BASE, config_dir=tmp_path, session_secret=SECRET) is not None


# ------------------------------------------------------------------- logs and paths


class TestAccessLogAndPrefix:
    def record(self, path: str) -> logging.LogRecord:
        return logging.LogRecord(
            "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
            ("127.0.0.1:5000", "GET", path, "1.1", 200), None,
        )

    def test_oauth_query_strings_are_redacted(self):
        record = self.record("/login/oauth/github/callback?code=SECRETCODE&state=SECRETSTATE")
        assert oauth.RedactQuery().filter(record) is True
        line = record.getMessage()
        assert "SECRET" not in line
        assert "/login/oauth/github/callback?<redacted>" in line

    def test_the_start_query_is_redacted_too(self):
        record = self.record("/login/oauth/google?code=ABCDEFGH&login=cookie-value")
        oauth.RedactQuery().filter(record)
        assert "cookie-value" not in record.getMessage()

    def test_other_paths_are_untouched(self):
        for path in ("/login?code=ABCD", "/config/opencode.json", "/login/oauth/github"):
            record = self.record(path)
            oauth.RedactQuery().filter(record)
            assert path in record.getMessage()

    def test_an_unexpected_record_shape_passes_through(self):
        record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, "plain", None, None)
        assert oauth.RedactQuery().filter(record) is True

    def test_the_app_installs_the_filter_once(self, settings):
        access = logging.getLogger("uvicorn.access")
        create_app(settings)
        create_app(settings)
        assert sum(isinstance(item, oauth.RedactQuery) for item in access.filters) == 1

    async def test_cookie_paths_and_the_form_follow_the_base_url_prefix(self, settings, idp, config_dir):
        write_users(config_dir, USERS)
        config = oauth_settings(settings, base_url="https://cfg.corp.example/opencode")
        async for instance in open_env(config, idp):
            page = await instance.client.get("/login")
            assert "path=/opencode/login" in page.headers["set-cookie"].lower()
            value = re.search(r'data-login="([^"]+)"', page.text).group(1)
            grant = await device_grant(instance)
            # The test client sits at the origin root, so hand it the cookie by hand.
            instance.client.cookies.set(oauth.LOGIN_COOKIE, value, path="/")
            started = await instance.client.get(
                "/login/oauth/oidc", params={"code": grant["user_code"], "login": value}
            )
            assert started.status_code == 302
            assert "path=/opencode/login/oauth/oidc/callback" in started.headers["set-cookie"].lower()
            params = {k: v[0] for k, v in parse_qs(urlsplit(started.headers["location"]).query).items()}
            assert params["redirect_uri"] == "https://cfg.corp.example/opencode/login/oauth/oidc/callback"
            instance.idp.nonce = params["nonce"]
            instance.client.cookies.set(oauth.STATE_COOKIE, params["state"], path="/")
            asking = await callback(instance, "oidc", params["state"])
            assert 'action="/opencode/login/oauth/confirm"' in asking.text
            confirm = next(
                item for item in asking.headers.get_list("set-cookie") if item.startswith(oauth.CONFIRM_COOKIE)
            )
            assert "path=/opencode/login/oauth/confirm" in confirm.lower()
