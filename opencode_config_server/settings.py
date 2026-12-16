"""Runtime settings, resolved from the environment once at import of the app."""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

#: Name of the environment variable the harness fills with the session token.
#: It appears in the manifest as `auth.env` and inside the corporate config as
#: `{env:<name>}`; the two must match or substitution silently yields "".
DEFAULT_SESSION_ENV = "OPENCODE_CORP_SESSION"


class SettingsError(RuntimeError):
    """Raised when the deployment is configured in a way that cannot work."""


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError as error:
        raise SettingsError(f"{name} must be an integer, got {raw!r}") from error


def _env_text(overrides: dict[str, object], key: str, variable: str) -> str:
    """A trimmed string setting: an explicit override wins over the environment."""
    return str(overrides.pop(key, os.getenv(variable, ""))).strip()


@dataclass(frozen=True)
class Settings:
    #: Public origin clients reach, without trailing slash. Must be https in
    #: production: the session token travels in headers and in skill URLs.
    base_url: str
    config_dir: Path
    users_file: Path
    session_secret: str
    session_env: str = DEFAULT_SESSION_ENV
    token_ttl_days: int = 90
    environment: str = "development"
    rate_limit_attempts: int = 10
    rate_limit_window_seconds: int = 300
    #: Lifetime of a browser-login code. The harness kills the login command
    #: after 10 minutes, so it is capped below that.
    device_ttl_seconds: int = 300
    #: Bifrost gateway origin. When set, `sk-bf-*` virtual keys are accepted as
    #: credentials and checked live against Bifrost; empty disables them.
    bifrost_url: str = ""
    #: Sessions opened with a virtual key are not in users.json, so revoking the
    #: key in Bifrost only ends them when they expire: keep them short.
    vk_token_ttl_days: int = 7
    bootstrap_enabled: bool = True
    skills_enabled: bool = True
    #: Honour X-Forwarded-For when rate limiting. Only enable behind a proxy
    #: you control, otherwise clients can forge their own rate-limit bucket.
    trust_proxy: bool = False
    #: With `trust_proxy`: how many proxies of yours append to X-Forwarded-For.
    #: The client is the N-th entry from the right; anything further left was
    #: written by the client and is not trusted.
    trusted_proxy_hops: int = 1
    #: Shared secret for the web admin panel at /admin. Empty disables the
    #: panel entirely (its routes are not even mounted).
    admin_token: str = field(default="", repr=False)
    #: Lifetime of a browser session in the admin panel.
    admin_session_hours: int = 8
    #: Sign-in with an identity provider on the browser login page (oauth.py).
    #: A provider is offered only when all of its variables are set.
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = field(default="", repr=False)
    #: Text of the generic OIDC button: "Continue with <label>".
    oidc_label: str = "SSO"
    oidc_scopes: str = "openid email profile"
    google_client_id: str = ""
    google_client_secret: str = field(default="", repr=False)
    github_client_id: str = ""
    github_client_secret: str = field(default="", repr=False)
    #: Only Google accounts of this Workspace domain may sign in ("" = any).
    google_hosted_domain: str = ""
    #: Per provider: may a *verified email* identify an account, or only the
    #: provider's stable subject id? Subject-only is the stricter choice.
    google_email_linking: bool = True
    github_email_linking: bool = True
    oidc_email_linking: bool = True
    #: Provider sign-ins one client IP may start per rate-limit window. Separate
    #: from failed-credential attempts: starting one is not an attack.
    oauth_start_attempts: int = 60
    ephemeral_secret: bool = field(default=False, compare=False)

    @property
    def production(self) -> bool:
        return self.environment == "production"

    @property
    def oauth_providers(self) -> tuple[str, ...]:
        """Providers offered on the login page: those with every variable set."""
        enabled = []
        if self.google_client_id and self.google_client_secret:
            enabled.append("google")
        if self.github_client_id and self.github_client_secret:
            enabled.append("github")
        if self.oidc_issuer and self.oidc_client_id and self.oidc_client_secret:
            enabled.append("oidc")
        return tuple(enabled)

    @property
    def oauth_incomplete(self) -> tuple[str, ...]:
        """Providers with some but not all of their variables: left disabled, and
        reported at startup so a typo does not pass for "not configured"."""
        groups = {
            "google": (self.google_client_id, self.google_client_secret),
            "github": (self.github_client_id, self.github_client_secret),
            "oidc": (self.oidc_issuer, self.oidc_client_id, self.oidc_client_secret),
        }
        return tuple(
            name
            for name, values in groups.items()
            if any(values) and not all(values) and name not in self.oauth_providers
        )

    @property
    def opencode_config_file(self) -> Path:
        """The corporate document. `.jsonc` wins so comments are the default."""
        jsonc = self.config_dir / "opencode.jsonc"
        return jsonc if jsonc.exists() else self.config_dir / "opencode.json"

    @property
    def variables_file(self) -> Path:
        """Global and per-user values for `{env:NAME}` (see variables.py)."""
        return self.config_dir / "variables.json"

    @property
    def state_dir(self) -> Path:
        """Runtime state the server writes itself (never edited by IT)."""
        return self.config_dir / ".state"

    @property
    def skills_dir(self) -> Path:
        return self.config_dir / "skills"

    @property
    def bootstrap_file(self) -> Path:
        return self.config_dir / "bootstrap" / "install.sh"

    @property
    def windows_bootstrap_file(self) -> Path:
        """The Windows counterpart of install.sh, run by login_script.ps1."""
        return self.config_dir / "bootstrap" / "install.ps1"


def load(**overrides: object) -> Settings:
    """Build settings from the environment, with explicit overrides for tests."""
    environment = str(overrides.pop("environment", os.getenv("OCS_ENV", "development")))
    base_url = str(overrides.pop("base_url", os.getenv("OCS_BASE_URL", "http://localhost:8000"))).rstrip("/")
    config_dir = Path(str(overrides.pop("config_dir", os.getenv("OCS_CONFIG_DIR", "./config")))).resolve()
    users_file = overrides.pop("users_file", os.getenv("OCS_USERS_FILE")) or config_dir / "users.json"
    secret = overrides.pop("session_secret", os.getenv("OCS_SESSION_SECRET"))

    ephemeral = False
    if not secret:
        if environment == "production":
            raise SettingsError(
                "OCS_SESSION_SECRET is required when OCS_ENV=production; "
                "generate one with: python -m opencode_config_server.secret"
            )
        # Development convenience: tokens stop working on restart, which is
        # noisy but never silently insecure.
        secret = secrets.token_urlsafe(48)
        ephemeral = True

    if environment == "production" and not base_url.startswith("https://"):
        raise SettingsError(f"OCS_BASE_URL must be https in production, got {base_url!r}")

    settings = Settings(
        base_url=base_url,
        config_dir=config_dir,
        users_file=Path(str(users_file)).resolve(),
        session_secret=str(secret),
        session_env=str(overrides.pop("session_env", os.getenv("OCS_SESSION_ENV", DEFAULT_SESSION_ENV))),
        token_ttl_days=int(overrides.pop("token_ttl_days", _env_int("OCS_TOKEN_TTL_DAYS", 90))),
        environment=environment,
        rate_limit_attempts=int(
            overrides.pop("rate_limit_attempts", _env_int("OCS_RATE_LIMIT_ATTEMPTS", 10)),
        ),
        rate_limit_window_seconds=int(
            overrides.pop("rate_limit_window_seconds", _env_int("OCS_RATE_LIMIT_WINDOW", 300)),
        ),
        device_ttl_seconds=int(overrides.pop("device_ttl_seconds", _env_int("OCS_DEVICE_TTL", 300))),
        bifrost_url=str(overrides.pop("bifrost_url", os.getenv("OCS_BIFROST_URL", ""))).rstrip("/"),
        vk_token_ttl_days=int(overrides.pop("vk_token_ttl_days", _env_int("OCS_VK_TOKEN_TTL_DAYS", 7))),
        bootstrap_enabled=bool(overrides.pop("bootstrap_enabled", _env_bool("OCS_BOOTSTRAP_ENABLED", True))),
        skills_enabled=bool(overrides.pop("skills_enabled", _env_bool("OCS_SKILLS_ENABLED", True))),
        trust_proxy=bool(overrides.pop("trust_proxy", _env_bool("OCS_TRUST_PROXY", False))),
        trusted_proxy_hops=int(overrides.pop("trusted_proxy_hops", _env_int("OCS_TRUSTED_PROXY_HOPS", 1))),
        admin_token=str(overrides.pop("admin_token", os.getenv("OCS_ADMIN_TOKEN", ""))).strip(),
        admin_session_hours=int(overrides.pop("admin_session_hours", _env_int("OCS_ADMIN_SESSION_HOURS", 8))),
        oidc_issuer=_env_text(overrides, "oidc_issuer", "OCS_OIDC_ISSUER"),
        oidc_client_id=_env_text(overrides, "oidc_client_id", "OCS_OIDC_CLIENT_ID"),
        oidc_client_secret=_env_text(overrides, "oidc_client_secret", "OCS_OIDC_CLIENT_SECRET"),
        oidc_label=_env_text(overrides, "oidc_label", "OCS_OIDC_LABEL") or "SSO",
        oidc_scopes=_env_text(overrides, "oidc_scopes", "OCS_OIDC_SCOPES") or "openid email profile",
        google_client_id=_env_text(overrides, "google_client_id", "OCS_GOOGLE_CLIENT_ID"),
        google_client_secret=_env_text(overrides, "google_client_secret", "OCS_GOOGLE_CLIENT_SECRET"),
        github_client_id=_env_text(overrides, "github_client_id", "OCS_GITHUB_CLIENT_ID"),
        github_client_secret=_env_text(overrides, "github_client_secret", "OCS_GITHUB_CLIENT_SECRET"),
        google_hosted_domain=_env_text(overrides, "google_hosted_domain", "OCS_GOOGLE_HOSTED_DOMAIN"),
        google_email_linking=bool(
            overrides.pop("google_email_linking", _env_bool("OCS_GOOGLE_EMAIL_LINKING", True))
        ),
        github_email_linking=bool(
            overrides.pop("github_email_linking", _env_bool("OCS_GITHUB_EMAIL_LINKING", True))
        ),
        oidc_email_linking=bool(overrides.pop("oidc_email_linking", _env_bool("OCS_OIDC_EMAIL_LINKING", True))),
        oauth_start_attempts=int(overrides.pop("oauth_start_attempts", _env_int("OCS_OAUTH_START_ATTEMPTS", 60))),
        ephemeral_secret=ephemeral,
    )
    if overrides:
        raise SettingsError(f"unknown settings: {', '.join(sorted(map(str, overrides)))}")
    if settings.production and settings.bifrost_url and not settings.bifrost_url.startswith("https://"):
        raise SettingsError(
            f"OCS_BIFROST_URL must be https in production (virtual keys travel to it), got {settings.bifrost_url!r}"
        )
    if settings.vk_token_ttl_days < 1:
        raise SettingsError(f"OCS_VK_TOKEN_TTL_DAYS must be at least 1, got {settings.vk_token_ttl_days}")
    if not 60 <= settings.device_ttl_seconds <= 540:
        raise SettingsError(
            f"OCS_DEVICE_TTL must be between 60 and 540 seconds (the harness gives up after 600), "
            f"got {settings.device_ttl_seconds}"
        )
    if settings.admin_token and len(settings.admin_token) < 32 and settings.production:
        raise SettingsError(
            "OCS_ADMIN_TOKEN must be at least 32 characters in production; "
            "generate one with: python -m opencode_config_server.secret --admin"
        )
    if not 1 <= settings.admin_session_hours <= 24:
        raise SettingsError(
            f"OCS_ADMIN_SESSION_HOURS must be between 1 and 24, got {settings.admin_session_hours}"
        )
    if settings.trusted_proxy_hops < 1:
        raise SettingsError(f"OCS_TRUSTED_PROXY_HOPS must be at least 1, got {settings.trusted_proxy_hops}")
    if settings.oauth_start_attempts < 1:
        raise SettingsError(f"OCS_OAUTH_START_ATTEMPTS must be at least 1, got {settings.oauth_start_attempts}")
    if settings.google_hosted_domain and not re.fullmatch(
        r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+",
        settings.google_hosted_domain,
    ):
        raise SettingsError(
            f"OCS_GOOGLE_HOSTED_DOMAIN must be a bare domain like example.com, got {settings.google_hosted_domain!r}"
        )
    if settings.oidc_issuer:
        if settings.production and not settings.oidc_issuer.startswith("https://"):
            raise SettingsError(
                f"OCS_OIDC_ISSUER must be https in production (the client secret travels to it), "
                f"got {settings.oidc_issuer!r}"
            )
        if not settings.oidc_issuer.startswith(("https://", "http://")):
            raise SettingsError(f"OCS_OIDC_ISSUER must be an http(s) URL, got {settings.oidc_issuer!r}")
        if "openid" not in settings.oidc_scopes.split():
            raise SettingsError(f"OCS_OIDC_SCOPES must include 'openid', got {settings.oidc_scopes!r}")
    if not settings.session_env.isidentifier():
        raise SettingsError(f"OCS_SESSION_ENV must be a valid variable name, got {settings.session_env!r}")
    return settings
