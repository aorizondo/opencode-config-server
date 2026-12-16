"""The web admin panel: access control, and every write it can make.

The panel edits the same files IT edits by hand, so the assertions look at the
files on disk and at what employees are then served, not only at the API.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from opencode_config_server import admin, configdoc, settings as settings_module, store
from opencode_config_server.app import create_app

from .conftest import API_KEY, PASSWORD

ADMIN_TOKEN = "admin-token-for-tests-0123456789abcdef"
BEARER = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
BASE = "https://cfg.corp.example"


@pytest.fixture
def admin_settings(settings):
    return replace(settings, admin_token=ADMIN_TOKEN)


@pytest.fixture
async def panel(admin_settings) -> httpx.AsyncClient:
    app = create_app(admin_settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
        yield client


@pytest.fixture
async def browser(panel) -> httpx.AsyncClient:
    """The panel as the page uses it: a session cookie plus the CSRF header."""
    response = await panel.post("/admin/api/session", json={"token": ADMIN_TOKEN})
    assert response.status_code == 200, response.text
    panel.headers["X-OCS-Admin"] = "1"
    return panel


def basic(name: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{name}:{password}".encode()).decode()}


# ------------------------------------------------------------------ access


class TestAccess:
    async def test_the_panel_does_not_exist_without_a_token(self, client):
        assert (await client.get("/admin")).status_code == 404
        assert (await client.get("/admin/api/overview", headers=BEARER)).status_code == 404

    async def test_api_requires_credentials(self, panel):
        response = await panel.get("/admin/api/overview")
        assert response.status_code == 401

    async def test_bearer_token_for_scripts(self, panel):
        assert (await panel.get("/admin/api/overview", headers=BEARER)).status_code == 200
        wrong = await panel.get("/admin/api/overview", headers={"Authorization": "Bearer nope"})
        assert wrong.status_code == 401

    async def test_wrong_tokens_are_rate_limited(self, admin_settings):
        app = create_app(replace(admin_settings, rate_limit_attempts=3))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
            for _ in range(3):
                await client.post("/admin/api/session", json={"token": "wrong"})
            blocked = await client.post("/admin/api/session", json={"token": ADMIN_TOKEN})
            assert blocked.status_code == 429

    async def test_session_cookie_is_locked_down(self, panel):
        response = await panel.post("/admin/api/session", json={"token": ADMIN_TOKEN})
        cookie = response.headers["set-cookie"]
        assert "HttpOnly" in cookie
        assert "SameSite=strict" in cookie
        assert "Path=/admin" in cookie
        assert "Secure" in cookie, "the base URL is https"
        assert ADMIN_TOKEN not in cookie

    async def test_cookie_requests_need_the_csrf_header(self, panel):
        await panel.post("/admin/api/session", json={"token": ADMIN_TOKEN})
        without = await panel.get("/admin/api/overview")
        assert without.status_code == 403
        assert (await panel.get("/admin/api/overview", headers={"X-OCS-Admin": "1"})).status_code == 200

    async def test_a_tampered_or_expired_cookie_is_refused(self, panel, admin_settings):
        sessions = admin.AdminSessions(admin_settings.session_secret, ADMIN_TOKEN, 3600)
        cookie, _ = sessions.issue()
        assert sessions.valid(cookie)
        expires, _, signature = cookie.partition(".")
        assert not sessions.valid(f"{int(expires) + 999}.{signature}")
        old, _ = sessions.issue(now=time.time() - 7200)
        assert not sessions.valid(old)
        panel.cookies.set(admin.COOKIE, f"{int(expires) + 999}.{signature}", domain="cfg.corp.example", path="/admin")
        assert (await panel.get("/admin/api/overview", headers={"X-OCS-Admin": "1"})).status_code == 401

    async def test_rotating_the_admin_token_ends_sessions(self, admin_settings):
        before = admin.AdminSessions(admin_settings.session_secret, ADMIN_TOKEN, 3600)
        after = admin.AdminSessions(admin_settings.session_secret, ADMIN_TOKEN + "-rotated", 3600)
        cookie, _ = before.issue()
        assert not after.valid(cookie)

    async def test_sign_out_clears_the_cookie(self, browser):
        response = await browser.delete("/admin/api/session")
        assert response.status_code == 200
        assert 'ocs_admin=""' in response.headers["set-cookie"] or "Max-Age=0" in response.headers["set-cookie"]

    async def test_employee_session_tokens_do_not_open_the_panel(self, panel):
        token = (await panel.post("/auth/token", headers={"X-Api-Key": API_KEY})).json()["token"]
        assert (await panel.get("/admin/api/overview", headers={"Authorization": f"Bearer {token}"})).status_code == 401


class TestPage:
    async def test_is_served_with_a_strict_csp(self, panel):
        page = await panel.get("/admin")
        assert page.status_code == 200
        csp = page.headers["content-security-policy"]
        assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
        assert page.headers["x-frame-options"] == "DENY"
        assert page.headers["cache-control"] == "no-store"
        assert "/admin/static/admin.js" in page.text
        assert "<script>" not in page.text, "no inline script: the CSP would block it"

    async def test_only_the_known_assets_are_served(self, panel):
        script = await panel.get("/admin/static/admin.js")
        assert script.status_code == 200 and script.headers["content-type"].startswith("text/javascript")
        assert (await panel.get("/admin/static/admin.css")).status_code == 200
        assert (await panel.get("/admin/static/index.html")).status_code == 404
        assert (await panel.get("/admin/static/..%2Fadmin.py")).status_code == 404

    def test_the_script_never_writes_html(self):
        source = (Path(admin.__file__).with_name("panel") / "admin.js").read_text(encoding="utf-8")
        assert "innerHTML" not in source and "insertAdjacentHTML" not in source and "outerHTML" not in source

    async def test_hidden_from_the_public_openapi_document(self, panel):
        schema = (await panel.get("/openapi.json")).json()
        assert not any(path.startswith("/admin") for path in schema["paths"])


# ------------------------------------------------------------------ configuration


class TestConfiguration:
    async def test_reports_the_file_as_stored(self, browser, config_dir):
        state = (await browser.get("/admin/api/config")).json()
        assert state["file"] == "opencode.jsonc"
        assert state["has_comments"] is True
        assert state["text"] == (config_dir / "opencode.jsonc").read_text(encoding="utf-8")
        assert state["etag"] == store.etag((config_dir / "opencode.jsonc").read_bytes())
        assert state["errors"] == [] and state["document"]["share"] == "disabled"

    async def test_text_saves_keep_comments_and_reach_employees(self, browser, config_dir, client):
        state = (await browser.get("/admin/api/config")).json()
        text = state["text"].replace('"share": "disabled"', '"share": "manual"')
        saved = await browser.put("/admin/api/config", json={"text": text, "etag": state["etag"]})
        assert saved.status_code == 200, saved.text
        on_disk = (config_dir / "opencode.jsonc").read_text(encoding="utf-8")
        assert "// " in on_disk and '"share": "manual"' in on_disk

        token = (await client.post("/auth/token", headers={"X-Api-Key": API_KEY})).json()["token"]
        served = (await client.get("/config/opencode.json", headers={"Authorization": f"Bearer {token}"})).json()
        assert served["share"] == "manual"

    async def test_form_saves_write_plain_json(self, browser, config_dir):
        state = (await browser.get("/admin/api/config")).json()
        document = state["document"]
        document["agents"]["helper"] = {"description": "Helps", "mode": "subagent"}
        saved = await browser.put("/admin/api/config", json={"document": document, "etag": state["etag"]})
        assert saved.status_code == 200, saved.text
        on_disk = json.loads((config_dir / "opencode.jsonc").read_text(encoding="utf-8"))
        assert on_disk["agents"]["helper"]["mode"] == "subagent"
        assert saved.json()["has_comments"] is False

    async def test_a_stale_editor_cannot_overwrite_a_newer_file(self, browser, config_dir):
        state = (await browser.get("/admin/api/config")).json()
        (config_dir / "opencode.jsonc").write_text('{"share": "auto"}', encoding="utf-8")
        response = await browser.put("/admin/api/config", json={"text": state["text"], "etag": state["etag"]})
        assert response.status_code == 409
        assert json.loads((config_dir / "opencode.jsonc").read_text())["share"] == "auto"

    @pytest.mark.parametrize(
        ("text", "message"),
        [
            ("{ not json", "not valid JSON"),
            ('{"agents": {"x": {"mode": "boss"}}}', "agents.x.mode"),
            ('{"commands": {"c": {"description": "no template"}}}', "commands.c.template"),
            ('{"instructions": ["{file:~/.ssh/id_rsa}"]}', "refusing to serve"),
        ],
    )
    async def test_invalid_documents_are_not_written(self, browser, config_dir, text, message):
        before = (config_dir / "opencode.jsonc").read_bytes()
        state = (await browser.get("/admin/api/config")).json()
        response = await browser.put("/admin/api/config", json={"text": text, "etag": state["etag"]})
        assert response.status_code == 422
        body = response.json()
        assert message in body["detail"] + " ".join(body["errors"])
        assert (config_dir / "opencode.jsonc").read_bytes() == before

    async def test_check_previews_what_employees_receive(self, browser, settings):
        response = await browser.post("/admin/api/config/check", json={"text": '{"skills": ["{server_url}/skills/{session_token}/"], "x": 1}'})
        body = response.json()
        assert body["rendered"]["skills"] == [f"{settings.base_url}/skills/{{env:{settings.session_env}}}/"]
        assert any("'x'" in warning for warning in body["warnings"])

    async def test_every_save_can_be_undone(self, browser, config_dir):
        original = (config_dir / "opencode.jsonc").read_text(encoding="utf-8")
        state = (await browser.get("/admin/api/config")).json()
        await browser.put("/admin/api/config", json={"text": '{"share": "auto"}', "etag": state["etag"]})

        history = (await browser.get("/admin/api/history", params={"doc": "config"})).json()
        assert history["viewable"] is True and len(history["versions"]) == 1
        version = history["versions"][0]["id"]
        old = (await browser.get(f"/admin/api/history/{version}", params={"doc": "config"})).json()
        assert old["text"] == original

        restored = await browser.post(f"/admin/api/history/{version}/restore", params={"doc": "config"}, json={})
        assert restored.status_code == 200
        assert (config_dir / "opencode.jsonc").read_text(encoding="utf-8") == original

    async def test_history_ids_cannot_escape(self, browser):
        response = await browser.get("/admin/api/history/..%2F..%2Fusers.json", params={"doc": "config"})
        assert response.status_code == 404

    @pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
    async def test_a_read_only_config_directory_is_reported(self, browser, config_dir):
        state = (await browser.get("/admin/api/config")).json()
        config_dir.chmod(0o555)
        try:
            assert (await browser.get("/admin/api/config")).json()["writable"] is False
            response = await browser.put("/admin/api/config", json={"text": "{}", "etag": state["etag"]})
            assert response.status_code == 409 and "read-only" in response.json()["detail"]
        finally:
            config_dir.chmod(0o755)


# ------------------------------------------------------------------ users


def users_on_disk(config_dir: Path) -> dict:
    return {entry["name"]: entry for entry in json.loads((config_dir / "users.json").read_text())["users"]}


class TestUsers:
    async def test_listing_never_exposes_hashes(self, browser):
        listing = (await browser.get("/admin/api/users")).json()
        names = {user["name"]: user for user in listing["users"]}
        assert names["ana.ruiz"]["password"] is True
        assert len(names["ci-runner"]["api_keys"]) == 1
        assert names["ex.employee"]["disabled"] is True
        assert "pbkdf2" not in json.dumps(listing) and "sha256:" not in json.dumps(listing)

    async def test_created_accounts_can_sign_in(self, browser, panel, config_dir):
        created = await browser.post("/admin/api/users", json={"name": "new.hire", "password": "a-long-password-1", "api_key": True})
        assert created.status_code == 200, created.text
        key = created.json()["api_key"]
        assert key.startswith("ock_")
        assert (await panel.post("/auth/token", headers=basic("new.hire", "a-long-password-1"))).status_code == 200
        assert (await panel.post("/auth/token", headers={"X-Api-Key": key})).status_code == 200

    @pytest.mark.parametrize(
        ("body", "status"),
        [
            ({"name": "ana.ruiz"}, 409),
            ({"name": "has space"}, 422),
            ({"name": "vk:team"}, 422),
            ({"name": "short.pw", "password": "short"}, 422),
        ],
    )
    async def test_rejected_new_users(self, browser, body, status):
        assert (await browser.post("/admin/api/users", json=body)).status_code == status

    async def test_disabling_cuts_off_existing_sessions(self, browser, panel):
        token = (await panel.post("/auth/token", headers={"X-Api-Key": API_KEY})).json()["token"]
        auth = {"Authorization": f"Bearer {token}"}
        assert (await panel.get("/config/opencode.json", headers=auth)).status_code == 200
        await browser.patch("/admin/api/users/ci-runner", json={"disabled": True})
        assert (await panel.get("/config/opencode.json", headers=auth)).status_code == 401
        await browser.patch("/admin/api/users/ci-runner", json={"disabled": False})
        assert (await panel.get("/config/opencode.json", headers=auth)).status_code == 200

    async def test_sign_out_everywhere_revokes_tokens(self, browser, panel, config_dir):
        token = (await panel.post("/auth/token", headers={"X-Api-Key": API_KEY})).json()["token"]
        revoked = await browser.post("/admin/api/users/ci-runner/revoke")
        assert revoked.json()["user"]["version"] == 2
        assert users_on_disk(config_dir)["ci-runner"]["version"] == 2
        response = await panel.get("/config/opencode.json", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401

    async def test_changing_a_password(self, browser, panel):
        changed = await browser.patch("/admin/api/users/ana.ruiz", json={"password": "the-new-password-9"})
        assert changed.status_code == 200
        assert (await panel.post("/auth/token", headers=basic("ana.ruiz", PASSWORD))).status_code == 401
        assert (await panel.post("/auth/token", headers=basic("ana.ruiz", "the-new-password-9"))).status_code == 200

    async def test_api_keys_are_added_and_removed_by_fingerprint(self, browser, panel):
        added = (await browser.post("/admin/api/users/ana.ruiz/api-keys")).json()
        assert (await panel.post("/auth/token", headers={"X-Api-Key": added["api_key"]})).status_code == 200
        removed = await browser.delete(f"/admin/api/users/ana.ruiz/api-keys/{added['fingerprint']}")
        assert removed.status_code == 200 and removed.json()["user"]["api_keys"] == []
        assert (await panel.post("/auth/token", headers={"X-Api-Key": added["api_key"]})).status_code == 401
        assert (await browser.delete("/admin/api/users/ana.ruiz/api-keys/000000000000")).status_code == 404

    async def test_an_existing_key_can_be_registered(self, browser, panel, config_dir):
        own = "key-issued-by-another-service-0123"
        created = await browser.post("/admin/api/users", json={"name": "ext.user", "api_key_value": own})
        assert created.status_code == 200, created.text
        assert created.json()["api_key"] is None, "a pasted key is never echoed back"
        assert own not in (config_dir / "users.json").read_text(), "only the digest is stored"
        issued = await panel.post("/auth/token", headers={"X-Api-Key": own})
        assert issued.status_code == 200 and issued.json()["subject"] == "ext.user"

        second = "another-existing-key-for-ana-456"
        added = await browser.post("/admin/api/users/ana.ruiz/api-keys", json={"key": second})
        assert added.status_code == 200 and added.json()["api_key"] is None
        assert (await panel.post("/auth/token", headers={"X-Api-Key": second})).json()["subject"] == "ana.ruiz"

    @pytest.mark.parametrize(
        ("key", "status"),
        [
            ("short-key", 422),
            ("has a space in the middle of it", 422),
            (API_KEY, 409),  # already ci-runner's: a key must map to one account
        ],
    )
    async def test_rejected_existing_keys(self, browser, key, status):
        response = await browser.post("/admin/api/users/ana.ruiz/api-keys", json={"key": key})
        assert response.status_code == status
        created = await browser.post("/admin/api/users", json={"name": "other.user", "api_key_value": key})
        assert created.status_code == status

    async def test_deleting_a_user(self, browser, panel, config_dir):
        assert (await browser.delete("/admin/api/users/ci-runner")).status_code == 200
        assert "ci-runner" not in users_on_disk(config_dir)
        assert (await panel.post("/auth/token", headers={"X-Api-Key": API_KEY})).status_code == 401
        assert (await browser.delete("/admin/api/users/ci-runner")).status_code == 404

    async def test_unknown_fields_in_users_json_survive_edits(self, browser, config_dir):
        path = config_dir / "users.json"
        document = json.loads(path.read_text())
        document["users"][0]["email"] = "ana@corp.example"
        document["note"] = "managed by IT"
        path.write_text(json.dumps(document))
        await browser.post("/admin/api/users/ana.ruiz/revoke")
        after = json.loads(path.read_text())
        assert after["note"] == "managed by IT"
        assert users_on_disk(config_dir)["ana.ruiz"]["email"] == "ana@corp.example"

    async def test_the_first_user_creates_users_json(self, browser, config_dir, panel):
        (config_dir / "users.json").unlink()
        listing = (await browser.get("/admin/api/users")).json()
        assert listing["exists"] is False and listing["error"] is None, "a fresh server is not an error"
        created = await browser.post("/admin/api/users", json={"name": "first.admin", "password": "a-long-password-1"})
        assert created.status_code == 200
        assert oct((config_dir / "users.json").stat().st_mode & 0o777) == "0o600"
        assert (await panel.post("/auth/token", headers=basic("first.admin", "a-long-password-1"))).status_code == 200
        assert (await browser.get("/admin/api/users")).json()["exists"] is True

    async def test_a_broken_users_json_is_never_overwritten(self, browser, config_dir):
        (config_dir / "users.json").write_text("{ broken", encoding="utf-8")
        response = await browser.post("/admin/api/users", json={"name": "someone"})
        assert response.status_code == 409 and "fix it by hand" in response.json()["detail"]
        assert (config_dir / "users.json").read_text() == "{ broken"

    async def test_old_versions_restore_but_never_display(self, browser, panel, config_dir):
        await browser.delete("/admin/api/users/ci-runner")
        history = (await browser.get("/admin/api/history", params={"doc": "users"})).json()
        assert history["viewable"] is False
        version = history["versions"][0]["id"]
        assert (await browser.get(f"/admin/api/history/{version}", params={"doc": "users"})).status_code == 403
        assert (await browser.post(f"/admin/api/history/{version}/restore", params={"doc": "users"}, json={})).status_code == 200
        assert (await panel.post("/auth/token", headers={"X-Api-Key": API_KEY})).status_code == 200


# ------------------------------------------------------------------ identities


class TestIdentities:
    async def test_listing_shows_linked_identities(self, browser):
        await browser.patch("/admin/api/users/ana.ruiz", json={"identities": ["github:583231"]})
        listing = (await browser.get("/admin/api/users")).json()
        names = {user["name"]: user for user in listing["users"]}
        assert names["ana.ruiz"]["identities"] == ["github:583231"]
        assert names["ci-runner"]["identities"] == []

    async def test_identities_are_normalized_and_written(self, browser, config_dir):
        response = await browser.patch(
            "/admin/api/users/ana.ruiz",
            json={"identities": ["google:112233", "github:583231", "oidc:email:Ana@Corp.example", "google:112233"]},
        )
        assert response.status_code == 200, response.text
        expected = ["google:112233", "github:583231", "oidc:email:ana@corp.example"]
        assert response.json()["user"]["identities"] == expected
        assert users_on_disk(config_dir)["ana.ruiz"]["identities"] == expected
        assert users_on_disk(config_dir)["ana.ruiz"]["password"], "other fields are left alone"

    @pytest.mark.parametrize(
        "value",
        ["myspace:1", "Google:112233", "google:", "google:has space", "oidc:email:not-an-address", "github"],
    )
    async def test_invalid_identities_are_refused_and_nothing_is_written(self, browser, config_dir, value):
        before = (config_dir / "users.json").read_text()
        response = await browser.patch("/admin/api/users/ana.ruiz", json={"identities": [value]})
        assert response.status_code == 422
        assert "identity" in response.json()["detail"]
        assert (config_dir / "users.json").read_text() == before

    async def test_an_identity_belongs_to_one_account(self, browser, config_dir):
        assert (await browser.patch("/admin/api/users/ci-runner", json={"identities": ["github:583231"]})).status_code == 200
        response = await browser.patch("/admin/api/users/ana.ruiz", json={"identities": ["github:583231"]})
        assert response.status_code == 409
        assert "ci-runner" in response.json()["detail"]
        assert "identities" not in users_on_disk(config_dir)["ana.ruiz"]

    async def test_keeping_your_own_identity_is_not_a_conflict(self, browser):
        await browser.patch("/admin/api/users/ana.ruiz", json={"identities": ["github:583231"]})
        response = await browser.patch("/admin/api/users/ana.ruiz", json={"identities": ["github:583231", "google:9"]})
        assert response.status_code == 200
        assert response.json()["user"]["identities"] == ["github:583231", "google:9"]

    async def test_removing_identities(self, browser, config_dir):
        await browser.patch("/admin/api/users/ana.ruiz", json={"identities": ["github:583231", "google:9"]})
        removed_one = await browser.patch("/admin/api/users/ana.ruiz", json={"identities": ["google:9"]})
        assert removed_one.json()["user"]["identities"] == ["google:9"]
        removed_all = await browser.patch("/admin/api/users/ana.ruiz", json={"identities": []})
        assert removed_all.status_code == 200 and removed_all.json()["user"]["identities"] == []
        assert "identities" not in users_on_disk(config_dir)["ana.ruiz"]

    async def test_unknown_user_is_404(self, browser):
        assert (await browser.patch("/admin/api/users/nobody", json={"identities": []})).status_code == 404


# ------------------------------------------------------------------ sign-in providers


class TestOAuthStatus:
    async def test_lists_every_provider_with_its_callback_and_status(self, browser):
        response = await browser.get("/admin/api/oauth")
        assert response.status_code == 200
        providers = {item["name"]: item for item in response.json()["providers"]}
        assert set(providers) == {"google", "github", "oidc"}
        assert all(item["status"] == "not_configured" for item in providers.values())
        assert providers["google"]["callback_url"] == f"{BASE}/login/oauth/google/callback"
        assert providers["oidc"]["label"] == "SSO"

    async def test_reports_enabled_and_incomplete_and_hides_secrets(self, admin_settings):
        configured = replace(
            admin_settings,
            google_client_id="google-public-client-id",
            google_client_secret="google-secret-must-not-leak",
            github_client_id="github-public-client-id",
            oidc_issuer="https://sso.corp.example",
            oidc_client_id="oidc-public-client-id",
            oidc_client_secret="",
            oidc_label="Entra",
        )
        app = create_app(configured)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
            response = await client.get("/admin/api/oauth", headers=BEARER)
        assert response.status_code == 200
        text = response.text
        assert "google-secret-must-not-leak" not in text
        assert "github-public-client-id" not in text and "oidc-public-client-id" not in text
        providers = {item["name"]: item for item in response.json()["providers"]}
        assert providers["google"]["status"] == "enabled"
        assert providers["github"]["status"] == "incomplete"
        assert providers["oidc"]["status"] == "incomplete"
        assert providers["oidc"]["label"] == "Entra"
        assert providers["github"]["callback_url"] == f"{BASE}/login/oauth/github/callback"

    async def test_requires_the_admin_session(self, panel):
        assert (await panel.get("/admin/api/oauth")).status_code == 401


# ------------------------------------------------------------------ skills


class TestSkills:
    async def test_lists_files_with_publication_status(self, browser):
        listing = (await browser.get("/admin/api/skills")).json()
        skill = next(item for item in listing["skills"] if item["name"] == "corp-standards")
        files = {item["path"]: item["published"] for item in skill["files"]}
        assert files["SKILL.md"] is True
        assert files["private.key"] is False
        assert skill["published"] is True and skill["version"]

    async def test_unpublished_files_are_not_readable(self, browser):
        response = await browser.get("/admin/api/skills/corp-standards/files/private.key")
        assert response.status_code == 422

    async def test_a_new_skill_is_published_to_employees(self, browser, panel, config_dir):
        created = await browser.post("/admin/api/skills", json={"name": "release-notes", "description": "Use when writing release notes"})
        assert created.status_code == 200, created.text
        text = (config_dir / "skills" / "release-notes" / "SKILL.md").read_text()
        assert "description: Use when writing release notes" in text

        token = (await panel.post("/auth/token", headers={"X-Api-Key": API_KEY})).json()["token"]
        index = (await panel.get(f"/skills/{token}/index.json")).json()
        assert "release-notes" in {skill["name"] for skill in index["skills"]}

    async def test_editing_a_file_changes_the_published_version(self, browser):
        before = next(s for s in (await browser.get("/admin/api/skills")).json()["skills"] if s["name"] == "corp-standards")
        current = (await browser.get("/admin/api/skills/corp-standards/files/SKILL.md")).json()
        saved = await browser.put(
            "/admin/api/skills/corp-standards/files/SKILL.md",
            json={"text": current["text"] + "\nMore rules.\n", "etag": current["etag"]},
        )
        assert saved.status_code == 200
        after = next(s for s in (await browser.get("/admin/api/skills")).json()["skills"] if s["name"] == "corp-standards")
        assert after["version"] != before["version"], "employees only re-download on a new version"

        stale = await browser.put("/admin/api/skills/corp-standards/files/SKILL.md", json={"text": "x", "etag": current["etag"]})
        assert stale.status_code == 409

    async def test_new_files_and_deletion(self, browser, config_dir):
        created = await browser.put("/admin/api/skills/corp-standards/files/references/new.md", json={"text": "# New\n", "etag": "absent"})
        assert created.status_code == 200
        assert (config_dir / "skills/corp-standards/references/new.md").read_text() == "# New\n"
        again = await browser.put("/admin/api/skills/corp-standards/files/references/new.md", json={"text": "# Other\n", "etag": "absent"})
        assert again.status_code == 409, "creating must not clobber an existing file"
        assert (await browser.delete("/admin/api/skills/corp-standards/files/references/new.md")).status_code == 200
        assert not (config_dir / "skills/corp-standards/references/new.md").exists()

    @pytest.mark.parametrize(
        ("path", "status"),
        [
            # The client normalises plain dot segments away (404); encoded ones reach the check.
            ("..%2Fescape.md", 422),
            ("references%2F..%2F..%2Fescape.md", 422),
            (".hidden.md", 422),
            ("binary.exe", 422),
            ("notes", 422),
        ],
    )
    async def test_paths_are_confined(self, browser, path, status):
        response = await browser.put(f"/admin/api/skills/corp-standards/files/{path}", json={"text": "x", "etag": "absent"})
        assert response.status_code == status

    async def test_size_limit(self, browser):
        big = "x" * (2 * 1024 * 1024 + 1)
        response = await browser.put("/admin/api/skills/corp-standards/files/big.md", json={"text": big, "etag": "absent"})
        assert response.status_code == 413

    async def test_warnings_for_a_skill_agents_would_ignore(self, browser):
        await browser.post("/admin/api/skills", json={"name": "vague", "description": "x"})
        current = (await browser.get("/admin/api/skills/vague/files/SKILL.md")).json()
        saved = await browser.put("/admin/api/skills/vague/files/SKILL.md", json={"text": "# no front matter\n", "etag": current["etag"]})
        assert any("no description" in warning for warning in saved.json()["warnings"])

    async def test_deleting_a_skill_keeps_its_files_in_history(self, browser, config_dir):
        assert (await browser.delete("/admin/api/skills/corp-standards")).status_code == 200
        assert not (config_dir / "skills/corp-standards").exists()
        history = (await browser.get("/admin/api/history", params={"doc": "skill:corp-standards/SKILL.md"})).json()
        assert len(history["versions"]) == 1

    async def test_bad_skill_names(self, browser):
        assert (await browser.post("/admin/api/skills", json={"name": "../x", "description": "d"})).status_code == 422
        assert (await browser.post("/admin/api/skills", json={"name": "corp-standards", "description": "d"})).status_code == 409
        assert (await browser.post("/admin/api/skills", json={"name": "ok", "description": "  "})).status_code == 422


# ------------------------------------------------------------------ installer


class TestInstaller:
    async def test_syntax_errors_are_refused(self, browser, config_dir):
        before = (config_dir / "bootstrap/install.sh").read_text()
        state = (await browser.get("/admin/api/bootstrap")).json()
        response = await browser.put("/admin/api/bootstrap", json={"text": "if then fi\n", "etag": state["etag"]})
        assert response.status_code == 422
        assert any("syntax error" in error for error in response.json()["errors"])
        assert (config_dir / "bootstrap/install.sh").read_text() == before

    async def test_a_saved_installer_is_what_employees_download(self, browser, panel):
        state = (await browser.get("/admin/api/bootstrap")).json()
        script = "#!/usr/bin/env bash\necho installed\n"
        saved = await browser.put("/admin/api/bootstrap", json={"text": script, "etag": state["etag"]})
        assert saved.status_code == 200
        token = (await panel.post("/auth/token", headers={"X-Api-Key": API_KEY})).json()["token"]
        served = await panel.get("/bootstrap/install.sh", headers={"Authorization": f"Bearer {token}"})
        assert served.text == script


# ------------------------------------------------------------------ store and checks


class TestStore:
    def test_writes_are_atomic_and_versioned(self, tmp_path):
        files = store.Store(tmp_path)
        target = tmp_path / "doc.txt"
        first = files.write("doc", target, b"one", expected="absent")
        files.write("doc", target, b"two", expected=first)
        assert target.read_bytes() == b"two"
        assert [files.snapshot("doc", item.id) for item in files.history("doc")] == [b"one"]
        assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]

    def test_conflicts(self, tmp_path):
        files = store.Store(tmp_path)
        target = tmp_path / "doc.txt"
        files.write("doc", target, b"one")
        with pytest.raises(store.Conflict):
            files.write("doc", target, b"two", expected=store.etag(b"something else"))
        with pytest.raises(store.Conflict):
            files.write("doc", target, b"two", expected="absent")

    def test_history_is_pruned_and_private(self, tmp_path):
        files = store.Store(tmp_path)
        target = tmp_path / "doc.txt"
        for number in range(store.KEEP + 5):
            files.write("doc", target, str(number).encode())
        versions = files.history("doc")
        assert len(versions) == store.KEEP
        assert files.snapshot("doc", versions[0].id) == str(store.KEEP + 3).encode()
        assert oct(files.root.stat().st_mode & 0o777) == "0o700"

    def test_file_mode_is_preserved(self, tmp_path):
        files = store.Store(tmp_path)
        target = tmp_path / "secret.json"
        files.write("users", target, b"{}", mode=0o600)
        files.write("users", target, b'{"a": 1}')
        assert oct(target.stat().st_mode & 0o777) == "0o600"

    def test_snapshot_ids_are_validated(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            store.Store(tmp_path).snapshot("doc", "../../etc/passwd")


class TestShapeChecks:
    def test_the_shipped_document_is_clean(self):
        text = (Path(__file__).parent.parent / "config" / "opencode.jsonc").read_text(encoding="utf-8")
        assert configdoc.check(configdoc.parse(text)) == ([], [])

    def test_literal_secrets_in_headers_are_flagged(self):
        _, warnings = configdoc.check(
            {"mcp": {"servers": {"docs": {"type": "remote", "url": "https://x", "headers": {"authorization": "Bearer abc"}}}}}
        )
        assert any("{env:NAME}" in warning for warning in warnings)

    def test_v1_style_mcp_is_flagged(self):
        _, warnings = configdoc.check({"mcp": {"docs": {"type": "remote", "url": "https://x"}}})
        assert any("mcp.servers" in warning for warning in warnings)

    def test_policies_use_their_own_vocabulary(self):
        errors, _ = configdoc.check({"policies": [{"action": "shell", "resource": "*", "effect": "ask"}]})
        assert len(errors) == 2


class TestSettings:
    def test_production_wants_a_long_admin_token(self, config_dir, monkeypatch):
        monkeypatch.setenv("OCS_ADMIN_TOKEN", "short")
        with pytest.raises(settings_module.SettingsError, match="OCS_ADMIN_TOKEN"):
            settings_module.load(
                environment="production", base_url="https://cfg.corp.example", config_dir=config_dir,
                session_secret="x" * 48,
            )

    def test_the_token_is_kept_out_of_repr(self, admin_settings):
        assert ADMIN_TOKEN not in repr(admin_settings)

    def test_the_panel_assets_ship_with_the_package(self):
        text = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        assert re.search(r'"panel/\*"', text)


# ------------------------------------------------------------------ Bifrost keys registered to accounts

#: Real virtual keys are sk-bf- plus a UUID.
ACTIVE_VK = "sk-bf-00000000-0000-4000-8000-00000000aaaa"
INACTIVE_VK = "sk-bf-00000000-0000-4000-8000-00000000bbbb"


@pytest.fixture
def fake_bifrost():
    import threading
    from http.server import ThreadingHTTPServer

    from .test_browser_login import FakeBifrost

    class RealLengthKeys(FakeBifrost):
        KEYS = {ACTIVE_VK: FakeBifrost.KEYS["sk-bf-active"], INACTIVE_VK: FakeBifrost.KEYS["sk-bf-inactive"]}

    server = ThreadingHTTPServer(("127.0.0.1", 0), RealLengthKeys)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


class TestRegisteredBifrostKeys:
    """A Bifrost virtual key pasted into an account signs in as that account."""

    async def register(self, client, key):
        response = await client.post(
            "/admin/api/users/ana.ruiz/api-keys", json={"key": key}, headers=BEARER
        )
        assert response.status_code == 200, response.text

    async def test_without_bifrost_it_is_a_plain_api_key(self, panel):
        await self.register(panel, ACTIVE_VK)
        issued = await panel.post("/auth/token", headers={"X-Api-Key": ACTIVE_VK})
        assert issued.status_code == 200 and issued.json()["subject"] == "ana.ruiz"

    async def test_with_bifrost_it_signs_in_as_the_account_while_active(self, admin_settings, fake_bifrost):
        app = create_app(replace(admin_settings, bifrost_url=fake_bifrost))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
            await self.register(client, ACTIVE_VK)
            issued = await client.post("/auth/token", headers={"X-Api-Key": ACTIVE_VK})
            assert issued.status_code == 200
            assert issued.json()["subject"] == "ana.ruiz", "the account, not vk:<name>: revocable from users.json"

    async def test_switched_off_in_bifrost_means_no_sign_in(self, admin_settings, fake_bifrost):
        app = create_app(replace(admin_settings, bifrost_url=fake_bifrost))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
            await self.register(client, INACTIVE_VK)
            rejected = await client.post("/auth/token", headers={"X-Api-Key": INACTIVE_VK})
            assert rejected.status_code == 401 and "inactive" in rejected.json()["detail"]

    async def test_a_disabled_account_wins_over_an_active_key(self, admin_settings, fake_bifrost):
        app = create_app(replace(admin_settings, bifrost_url=fake_bifrost))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
            await self.register(client, ACTIVE_VK)
            await client.patch("/admin/api/users/ana.ruiz", json={"disabled": True}, headers=BEARER)
            rejected = await client.post("/auth/token", headers={"X-Api-Key": ACTIVE_VK})
            assert rejected.status_code == 401 and "disabled" in rejected.json()["detail"]


class TestMcpCommands:
    """OpenCode runs command[0] with command[1:] as arguments, without a shell."""

    def test_a_joined_command_line_is_flagged(self):
        _, warnings = configdoc.check(
            {"mcp": {"servers": {"fs": {"type": "local", "command": ["npx -y @modelcontextprotocol/server-filesystem /srv"]}}}}
        )
        assert any("single string with spaces" in warning for warning in warnings)
        _, clean = configdoc.check(
            {"mcp": {"servers": {"fs": {"type": "local", "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/srv"]}}}}
        )
        assert clean == []

    def test_tilde_is_flagged(self):
        _, warnings = configdoc.check({"mcp": {"servers": {"fs": {"type": "local", "command": ["npx", "server", "~/projects"]}}}})
        assert any("not expanded" in warning for warning in warnings)

    @pytest.mark.skipif(__import__("shutil").which("node") is None, reason="needs node to run the panel script")
    def test_the_panel_splits_command_lines_like_a_shell(self):
        import subprocess

        script = r"""
const src = require("fs").readFileSync(process.argv[1], "utf8");
const body = src.slice(src.indexOf("  function splitCommand"), src.indexOf("  function formatBytes"));
const { splitCommand, joinCommand } = new Function(body + "; return { splitCommand, joinCommand };")();
const cases = JSON.parse(process.argv[2]);
const out = cases.map(([line]) => splitCommand(line));
const round = cases.map(([, want]) => splitCommand(joinCommand(want)).args);
console.log(JSON.stringify({ out, round }));
"""
        cases = [
            ['npx -y @scope/server "/home/ana/My Projects"', ["npx", "-y", "@scope/server", "/home/ana/My Projects"]],
            ["docker run -i --rm mcp/fetch", ["docker", "run", "-i", "--rm", "mcp/fetch"]],
            ["node -e 'console.log(\"a b\")'", ["node", "-e", 'console.log("a b")']],
            ['cmd My\\ Dir "say \\"hi\\""', ["cmd", "My Dir", 'say "hi"']],
            ["C:\\tools\\mcp.exe --flag", ["C:\\tools\\mcp.exe", "--flag"]],
            ["  uvx  mcp-server-git  --repository {env:HOME}/repo ", ["uvx", "mcp-server-git", "--repository", "{env:HOME}/repo"]],
        ]
        panel = Path(admin.__file__).with_name("panel") / "admin.js"
        result = subprocess.run(["node", "-e", script, str(panel), json.dumps(cases)], capture_output=True, text=True, check=True)
        data = json.loads(result.stdout)
        assert [item["args"] for item in data["out"]] == [want for _, want in cases]
        assert data["round"] == [want for _, want in cases], "what the panel shows splits back to the same list"
        unclosed = subprocess.run(["node", "-e", script, str(panel), json.dumps([['npx "abc', []]])], capture_output=True, text=True, check=True)
        assert "closing" in json.loads(unclosed.stdout)["out"][0]["error"]
