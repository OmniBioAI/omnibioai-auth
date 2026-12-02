"""
OmniBioAI app.core.config.

Purpose:
    Defines Settings with DATABASE_URL methods for app.core.config.

Author:
    Manish Kumar <manish@omnibioai.org>
"""

import os
import base64
import json
import re
import ipaddress
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()


def parse_license_allowed_validity_days(raw: str | None) -> tuple[int, ...]:
    """Parse positive comma-separated validity periods; empty disables issuance."""
    if raw is None or not raw.strip():
        return ()
    values: list[int] = []
    for item in raw.split(","):
        token = item.strip()
        if not token or not token.isdecimal() or int(token) <= 0:
            raise ValueError(
                "LICENSE_ALLOWED_VALIDITY_DAYS must be positive comma-separated day counts"
            )
        values.append(int(token))
    return tuple(sorted(set(values)))


def load_license_key_pepper() -> str:
    """Read the legacy, unversioned verifier pepper for NULL-version rows."""
    inline = os.getenv("LICENSE_KEY_PEPPER", "")
    secret_file = os.getenv("LICENSE_KEY_PEPPER_FILE", "")
    if inline and secret_file:
        raise ValueError("Configure only one of LICENSE_KEY_PEPPER or LICENSE_KEY_PEPPER_FILE")
    if secret_file:
        try:
            with open(secret_file, "rb") as handle:
                value = handle.read().strip().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            raise ValueError("Configured LICENSE_KEY_PEPPER_FILE cannot be read as UTF-8") from None
    else:
        value = inline
    if value and len(value.encode("utf-8")) < 32:
        raise ValueError("LICENSE_KEY_PEPPER must contain at least 32 bytes")
    return value


def load_versioned_license_key_peppers() -> tuple[dict[str, bytes], str]:
    """Load explicit pepper IDs and the active ID for newly issued licenses.

    The JSON/file value is a mapping of validated key IDs to base64-encoded
    pepper bytes. The legacy single pepper is deliberately not promoted to an
    active version implicitly; operators must explicitly configure its bytes
    in this ring and select its ID before new issuance can use it.
    """
    inline = os.getenv("LICENSE_KEY_PEPPERS_JSON", "")
    filename = os.getenv("LICENSE_KEY_PEPPERS_FILE", "")
    active = os.getenv("LICENSE_KEY_ACTIVE_PEPPER_ID", "")
    if bool(inline) == bool(filename):
        if active:
            raise ValueError("Active license pepper ID requires a versioned pepper ring")
        return {}, ""
    try:
        raw = inline if inline else Path(filename).read_text(encoding="utf-8")
        configured = json.loads(raw)
        if not isinstance(configured, dict) or not configured:
            raise ValueError()
        peppers: dict[str, bytes] = {}
        for pepper_id, encoded in configured.items():
            if (
                not isinstance(pepper_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", pepper_id)
                or not isinstance(encoded, str)
            ):
                raise ValueError()
            value = base64.b64decode(encoded, validate=True)
            if len(value) < 32:
                raise ValueError()
            peppers[pepper_id] = value
        if not active or active not in peppers:
            raise ValueError()
        return peppers, active
    except (OSError, UnicodeError, ValueError, TypeError, json.JSONDecodeError):
        raise ValueError("Versioned license pepper configuration is unavailable or invalid") from None


def load_email_otp_pepper() -> str:
    inline = os.getenv("EMAIL_MFA_OTP_PEPPER", "")
    secret_file = os.getenv("EMAIL_MFA_OTP_PEPPER_FILE", "")
    if inline and secret_file:
        raise ValueError("Configure only one email OTP pepper source")
    if secret_file:
        try:
            with open(secret_file, "rb") as handle:
                value = handle.read().strip().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            raise ValueError("Configured email OTP pepper file is unavailable") from None
    else:
        value = inline
    if value and len(value.encode("utf-8")) < 32:
        raise ValueError("Email OTP pepper must contain at least 32 bytes")
    return value

class Settings:
    APP_ENV = os.getenv("APP_ENV", "production").strip().lower()
    ADMIN_BOOTSTRAP_EMAIL = os.getenv("ADMIN_BOOTSTRAP_EMAIL", "").strip().lower()
    AUTH_STARTUP_SCHEMA_MODE = os.getenv("AUTH_STARTUP_SCHEMA_MODE", "validate").strip().lower()
    DB_USER = os.getenv("DB_USER")
    DB_PASSWORD = os.getenv("DB_PASSWORD")
    DB_HOST = os.getenv("DB_HOST", "localhost")
    DB_PORT = os.getenv("DB_PORT", "3306")
    DB_NAME = os.getenv("DB_NAME", "omnibioai")

    SECRET_KEY = os.getenv("SECRET_KEY")
    # Independent HMAC key for Auth audit records. Store as hexadecimal
    # text representing at least 32 random bytes in the protected runtime
    # secret store; there is deliberately no application-secret fallback.
    AUTH_AUDIT_INTEGRITY_KEY = os.getenv("AUTH_AUDIT_INTEGRITY_KEY", "")
    ALGORITHM = "HS256"

    # SSO Phase 2 PR15: which algorithm *newly issued* tokens are signed
    # with. Defaults to HS256 so existing deployments see zero behavior
    # change unless an operator explicitly opts in. Verification (see
    # core/jwt.py::decode_token) always accepts both HS256 and RS256
    # regardless of this setting -- it inspects each token's own `alg`
    # header rather than trusting this value, since already-issued HS256
    # tokens must keep validating through and past any switch to RS256.
    JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")

    # PEM-encoded RSA keypair for RS256 signing/verification and the
    # GET /.well-known/jwks.json endpoint. Both unset -> core/rsa_keys.py
    # generates an ephemeral, process-local keypair (dev/test only; see
    # that module's docstring for why it's unsafe in production). Only
    # JWT_PRIVATE_KEY is strictly required to sign+verify locally, but an
    # operator should set both: JWT_PUBLIC_KEY is what a *different*
    # service would eventually fetch/pin instead of deriving it from the
    # private key, and setting it explicitly here keeps the two in sync
    # with whatever's actually deployed.
    JWT_PRIVATE_KEY = os.getenv("JWT_PRIVATE_KEY", "")
    JWT_PUBLIC_KEY = os.getenv("JWT_PUBLIC_KEY", "")

    # Password login continues issuing HS256 tokens for compatibility with
    # the current Admin/Studio contract. Production must provide the shared
    # HS256 key explicitly; no test/dev fallback is accepted at startup.
    if APP_ENV == "production" and JWT_ALGORITHM != "HS256":
        raise RuntimeError("Production Auth release requires the approved HS256 contract")
    if APP_ENV == "production" and (not SECRET_KEY or len(SECRET_KEY.encode("utf-8")) < 32):
        raise RuntimeError("Production Auth requires a persistent SECRET_KEY of at least 32 bytes")

    # Email MFA remains opt-in and applies consistently to active local
    # password accounts (including Studio users) when enabled.
    EMAIL_MFA_ENABLED = os.getenv("EMAIL_MFA_ENABLED", "false").lower() == "true"
    ORG_INVITATIONS_ENABLED = os.getenv("ORG_INVITATIONS_ENABLED", "false").lower() == "true"
    ORG_INVITATION_ACCEPT_URL = os.getenv("ORG_INVITATION_ACCEPT_URL", "").strip()
    ORG_INVITATION_TTL_SECONDS = int(os.getenv("ORG_INVITATION_TTL_SECONDS", "604800"))
    ORG_INVITATION_MAX_ACCEPT_ATTEMPTS = int(os.getenv("ORG_INVITATION_MAX_ACCEPT_ATTEMPTS", "5"))
    EMAIL_MFA_OTP_PEPPER = load_email_otp_pepper()
    EMAIL_SERVICE_SEND_URL = os.getenv("EMAIL_SERVICE_SEND_URL", "")
    EMAIL_SERVICE_TOKEN = os.getenv("EMAIL_SERVICE_TOKEN", "")
    EMAIL_FROM_ADDRESS = os.getenv("EMAIL_FROM_ADDRESS", "security@omnibioai.org")
    RESEARCH_INQUIRY_ENABLED = os.getenv("RESEARCH_INQUIRY_ENABLED", "false").lower() == "true"
    RESEARCH_INQUIRY_NOTIFICATION_TO = os.getenv("RESEARCH_INQUIRY_NOTIFICATION_TO", "").strip().lower()
    RESEARCH_INQUIRY_HMAC_KEY = os.getenv("RESEARCH_INQUIRY_HMAC_KEY", "")
    # Confirm only after the provider's retry deduplication contract is verified.
    RESEARCH_INQUIRY_NOTIFICATION_IDEMPOTENCY_CONFIRMED = os.getenv("RESEARCH_INQUIRY_NOTIFICATION_IDEMPOTENCY_CONFIRMED", "false").lower() == "true"
    RESEARCH_INQUIRY_NOTIFICATION_MAX_ATTEMPTS = max(1, int(os.getenv("RESEARCH_INQUIRY_NOTIFICATION_MAX_ATTEMPTS", "5")))
    # Planning value only. No deletion scheduler is enabled by this setting.
    RESEARCH_INQUIRY_RETENTION_DAYS = max(1, int(os.getenv("RESEARCH_INQUIRY_RETENTION_DAYS", "730")))
    RESEARCH_INQUIRY_RATE_LIMIT = max(1, int(os.getenv("RESEARCH_INQUIRY_RATE_LIMIT", "5")))
    RESEARCH_INQUIRY_RATE_WINDOW_SECONDS = max(60, int(os.getenv("RESEARCH_INQUIRY_RATE_WINDOW_SECONDS", "600")))
    RESEARCH_INQUIRY_TRUSTED_PROXIES = tuple(
        ipaddress.ip_network(value.strip(), strict=False)
        for value in os.getenv("RESEARCH_INQUIRY_TRUSTED_PROXIES", "").split(",") if value.strip()
    )
    if RESEARCH_INQUIRY_ENABLED and len(RESEARCH_INQUIRY_HMAC_KEY.encode("utf-8")) < 32:
        raise RuntimeError("Enabled research inquiries require RESEARCH_INQUIRY_HMAC_KEY of at least 32 bytes")
    if RESEARCH_INQUIRY_NOTIFICATION_TO and not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", RESEARCH_INQUIRY_NOTIFICATION_TO):
        raise RuntimeError("Research inquiry notification recipient must be a single email address")
    if any(network.prefixlen == 0 for network in RESEARCH_INQUIRY_TRUSTED_PROXIES):
        raise RuntimeError("Research inquiry trusted proxies must not trust every address")
    EMAIL_MFA_TTL_SECONDS = 300
    EMAIL_MFA_MAX_ATTEMPTS = 5
    EMAIL_MFA_RESEND_COOLDOWN_SECONDS = 60
    EMAIL_MFA_MAX_SENDS_PER_HOUR = int(os.getenv("EMAIL_MFA_MAX_SENDS_PER_HOUR", "5"))
    if APP_ENV == "production" and EMAIL_MFA_ENABLED and (
        not EMAIL_MFA_OTP_PEPPER or not EMAIL_SERVICE_SEND_URL or not EMAIL_SERVICE_TOKEN
    ):
        raise RuntimeError("Enabled production email MFA requires pepper and delivery configuration")

    # PR12: iss/aud claims identifying this service as the token issuer and
    # the platform as the intended audience. Verified opportunistically (see
    # core/jwt.py::decode_token) -- present-and-mismatched is always
    # rejected, but a token that predates this claim entirely (issued
    # before a rolling deploy of this change, or a synthetic test token)
    # still validates, same migration-window philosophy as JWT_ALGORITHM
    # above.
    JWT_ISSUER = os.getenv("JWT_ISSUER", "omnibioai-auth")
    JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "omnibioai-platform")
    DELEGATED_EXECUTION_TOKEN_EXPIRE_MINUTES = int(os.getenv("DELEGATED_EXECUTION_TOKEN_EXPIRE_MINUTES", "5"))
    # Service-only ToolServer registration credential (TES startup). Short:
    # it is requested immediately before the one POST /register_tools call.
    TOOLSERVER_REGISTRATION_TOKEN_EXPIRE_MINUTES = int(os.getenv("TOOLSERVER_REGISTRATION_TOKEN_EXPIRE_MINUTES", "5"))
    # Workbench -> Lakehouse API delegation (ADR-LH-001). Lifetime reuses
    # DELEGATED_EXECUTION_TOKEN_EXPIRE_MINUTES, hard-capped at 300 s in
    # lakehouse_delegation_service. Fixed-window request budgets per
    # *authenticated* client (record_attempt, same as service mint).
    # Introspection is per Lakehouse request (30 s positive cache on the
    # Lakehouse side, D-12), hence the larger default.
    LAKEHOUSE_DELEGATION_RATE_LIMIT = max(1, int(os.getenv("LAKEHOUSE_DELEGATION_RATE_LIMIT", "600")))
    LAKEHOUSE_DELEGATION_RATE_WINDOW_SECONDS = max(1, int(os.getenv("LAKEHOUSE_DELEGATION_RATE_WINDOW_SECONDS", "60")))
    LAKEHOUSE_INTROSPECTION_RATE_LIMIT = max(1, int(os.getenv("LAKEHOUSE_INTROSPECTION_RATE_LIMIT", "6000")))
    LAKEHOUSE_INTROSPECTION_RATE_WINDOW_SECONDS = max(
        1, int(os.getenv("LAKEHOUSE_INTROSPECTION_RATE_WINDOW_SECONDS", "60")))
    # The intended service principals, by OAuth client_id (comma-separated):
    # the Workbench client may request delegations, the dedicated Lakehouse API
    # client may introspect them. Holding the scope is necessary but not
    # sufficient (#107 review, B-1). Empty (the default) refuses every caller,
    # so both endpoints are inert until an owner provisions and lists a client.
    LAKEHOUSE_DELEGATE_CLIENT_IDS = frozenset(
        v.strip() for v in os.getenv("LAKEHOUSE_DELEGATE_CLIENT_IDS", "").split(",") if v.strip())
    LAKEHOUSE_INTROSPECT_CLIENT_IDS = frozenset(
        v.strip() for v in os.getenv("LAKEHOUSE_INTROSPECT_CLIENT_IDS", "").split(",") if v.strip())
    if LAKEHOUSE_DELEGATE_CLIENT_IDS & LAKEHOUSE_INTROSPECT_CLIENT_IDS:
        raise RuntimeError("A client may not be listed in both LAKEHOUSE_DELEGATE_CLIENT_IDS and "
                           "LAKEHOUSE_INTROSPECT_CLIENT_IDS (D-12)")

    # API-key exchange (POST /auth/api-keys/exchange): the gateway trades an
    # omni_sk_ key for a short-lived access token it forwards downstream.
    # The endpoint is only callable with this shared secret (gateway <->
    # auth); empty disables the endpoint entirely (fails closed with 503).
    API_KEY_EXCHANGE_SECRET = os.getenv("API_KEY_EXCHANGE_SECRET", "")
    API_KEY_TOKEN_EXPIRE_MINUTES = int(os.getenv("API_KEY_TOKEN_EXPIRE_MINUTES", "5"))

    # M16 (BYOK provider-key reveal): the one path where a stored
    # organization provider key is ever decrypted and leaves this
    # service -- POST /internal/organizations/{id}/provider-keys/
    # {provider}/reveal, called only by omnibioai-api-gateway immediately
    # before it forwards a /v1/literature/answers call that requested
    # that provider, and never persisted or logged by the caller. Same
    # fail-closed shape as API_KEY_EXCHANGE_SECRET above: empty disables
    # the endpoint entirely (503), not a silent no-auth fallback.
    PROVIDER_KEY_REVEAL_SECRET = os.getenv("PROVIDER_KEY_REVEAL_SECRET", "")

    # Generic integration credentials. Workbench owns provider policy;
    # Auth fetches the non-secret policy projection and fails closed when
    # it is unavailable. The resolver secret authenticates only the
    # Workbench service and never authorizes a reference by itself.
    WORKBENCH_PROVIDER_POLICY_BASE_URL = os.getenv(
        "WORKBENCH_PROVIDER_POLICY_BASE_URL",
        "http://workbench:8000/plugins/integration_connections/internal/providers",
    ).rstrip("/")
    INTEGRATION_CREDENTIAL_SERVICE_SECRET = os.getenv("INTEGRATION_CREDENTIAL_SERVICE_SECRET", "")
    INTEGRATION_CREDENTIAL_REFERENCE_TTL_SECONDS = min(
        max(int(os.getenv("INTEGRATION_CREDENTIAL_REFERENCE_TTL_SECONDS", "300")), 30), 900
    )

    ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 15))

    # #96: POST /service/mint-user-token. Minted tokens live shorter than a
    # login's access token (capped at ACCESS_TOKEN_EXPIRE_MINUTES), and each
    # caller gets a fixed-window request budget.
    SERVICE_MINT_TOKEN_TTL_SECONDS = max(30, int(os.getenv("SERVICE_MINT_TOKEN_TTL_SECONDS", "300")))
    SERVICE_MINT_RATE_LIMIT = max(1, int(os.getenv("SERVICE_MINT_RATE_LIMIT", "300")))
    SERVICE_MINT_RATE_WINDOW_SECONDS = max(1, int(os.getenv("SERVICE_MINT_RATE_WINDOW_SECONDS", "60")))
    REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", 7))

    # Phase 2 PR1: client_credentials-grant tokens are a service identity,
    # not a user session -- kept shorter-lived than a normal access token
    # since there's no refresh_token to fall back on (RFC 6749 SS4.4.3); a
    # compromised one self-expires quickly rather than lingering for the
    # full 15 minutes a user access token gets.
    CLIENT_CREDENTIALS_TOKEN_EXPIRE_MINUTES = int(
        os.getenv("CLIENT_CREDENTIALS_TOKEN_EXPIRE_MINUTES", 10)
    )

    # Phase 2 PR3: an org admin's issuer URL is untrusted input this
    # service makes a real HTTP request to (OIDC discovery) -- require
    # HTTPS by default. Only reason to ever set this false is standing up
    # a local/self-hosted test IdP without TLS during development; real
    # deployments should never override it.
    REQUIRE_HTTPS_FOR_SSO_ISSUER = os.getenv("REQUIRE_HTTPS_FOR_SSO_ISSUER", "true").lower() == "true"

    # Comma-separated allowlist of browser origins permitted to call this API
    # directly (e.g. omnibioai-studio's web build). Production domains match
    # the CORS_ALLOWED_ORIGINS already set for the lims service in
    # docker-compose.yml; localhost:5174 covers the Vite dev server.
    CORS_ALLOWED_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ALLOWED_ORIGINS",
            "http://localhost:5174,http://127.0.0.1:5174,"
            "https://webstudio.omnibioai.org,https://app.omnibioai.org,https://lims.omnibioai.org,https://omnibioai.org,https://www.omnibioai.org",
        ).split(",")
        if origin.strip()
    ]

    if RESEARCH_INQUIRY_ENABLED and "*" in CORS_ALLOWED_ORIGINS:
        raise RuntimeError("Research inquiries require explicit CORS origins")

    # OAuth2 SSO — optional. Empty defaults mean the stack starts fine with
    # SSO unconfigured; /auth/{provider}/login returns 503 until a client
    # id/secret pair is set for that provider.
    GOOGLE_OAUTH_CLIENT_ID = os.getenv("GOOGLE_OAUTH_CLIENT_ID", "")
    GOOGLE_OAUTH_CLIENT_SECRET = os.getenv("GOOGLE_OAUTH_CLIENT_SECRET", "")
    GITHUB_OAUTH_CLIENT_ID = os.getenv("GITHUB_OAUTH_CLIENT_ID", "")
    GITHUB_OAUTH_CLIENT_SECRET = os.getenv("GITHUB_OAUTH_CLIENT_SECRET", "")
    MICROSOFT_OAUTH_CLIENT_ID = os.getenv("MICROSOFT_OAUTH_CLIENT_ID", "")
    MICROSOFT_OAUTH_CLIENT_SECRET = os.getenv("MICROSOFT_OAUTH_CLIENT_SECRET", "")

    # Must exactly match the redirect URIs registered with each provider.
    OAUTH_REDIRECT_BASE_URL = os.getenv("OAUTH_REDIRECT_BASE_URL", "https://webstudio.omnibioai.org")
    # Where the browser is sent after GET /auth/{provider}/callback completes
    # (carries the token, or a link-confirmation prompt, as query params).
    FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "https://webstudio.omnibioai.org")

    # Platform-owner SSO into first-party services (opt-in).  The LIMS
    # client is deliberately environment-registered for the first rollout;
    # no browser authorization-code endpoint is enabled unless all three
    # values are configured.  The secret is compared server-side and is
    # never returned to a browser.
    LIMS_SSO_CLIENT_ID = os.getenv("LIMS_SSO_CLIENT_ID", "")
    LIMS_SSO_CLIENT_SECRET = os.getenv("LIMS_SSO_CLIENT_SECRET", "")
    LIMS_SSO_REDIRECT_URI = os.getenv("LIMS_SSO_REDIRECT_URI", "")
    LIMS_SSO_CODE_TTL_SECONDS = int(os.getenv("LIMS_SSO_CODE_TTL_SECONDS", "60"))

    # GHCR credential returned by /license/pull-token to a licensed Electron
    # client right before it `docker pull`s a private image -- same secret
    # the now-decommissioned license_server.py exposed (Phase 1 PR4 cutover).
    GHCR_PULL_TOKEN = os.getenv("GHCR_PULL_TOKEN", "")

    # License issuance fails closed until an independent verifier key ring,
    # explicit active pepper ID, and allowed durations are configured. The
    # legacy single pepper is retained only to verify NULL-version rows.
    LICENSE_KEY_PEPPER = load_license_key_pepper()
    LICENSE_KEY_PEPPERS, LICENSE_KEY_ACTIVE_PEPPER_ID = load_versioned_license_key_peppers()
    LICENSE_ALLOWED_VALIDITY_DAYS = parse_license_allowed_validity_days(
        os.getenv("LICENSE_ALLOWED_VALIDITY_DAYS", "")
    )

    # HIPAA Phase 1 PR1: local-password login brute-force protection
    # (app/core/rate_limit.py, app/services/login_throttle_service.py).
    # Three independently-tunable layers -- account, source IP, and the
    # (account, IP) pair -- see login_throttle_service.py's module
    # docstring for why all three exist and what each defends against.
    # Every _MAX_ATTEMPTS/_WINDOW_SECONDS/_LOCKOUT_SECONDS default below
    # is a production-safe starting point, not a hard requirement --
    # operators tune via env var, no code change or redeploy needed
    # (this Settings class already re-reads os.getenv on process start,
    # same as every other setting here).
    RATE_LIMIT_ENABLED = os.getenv("RATE_LIMIT_ENABLED", "true").lower() == "true"

    # Account dimension: keyed on a truncated SHA-256 of the submitted
    # email (not the raw address -- consistent with this module's own
    # "don't retain unnecessary account-identifying data" requirement,
    # and with the existing _hash_refresh_token/_hash_key convention
    # elsewhere in this service). Primary defense against an attacker
    # who varies source IP but targets one account.
    RATE_LIMIT_ACCOUNT_MAX_ATTEMPTS = int(os.getenv("RATE_LIMIT_ACCOUNT_MAX_ATTEMPTS", 10))
    RATE_LIMIT_ACCOUNT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_ACCOUNT_WINDOW_SECONDS", 900))
    RATE_LIMIT_ACCOUNT_LOCKOUT_SECONDS = int(os.getenv("RATE_LIMIT_ACCOUNT_LOCKOUT_SECONDS", 900))

    # IP dimension: keyed on source IP. Primary defense against an
    # attacker who varies the account (credential stuffing / spraying)
    # but attacks from one IP. Threshold is deliberately higher than the
    # account dimension -- a shared/corporate/NAT IP can legitimately
    # produce more failed attempts across many real users than one
    # account ever should.
    RATE_LIMIT_IP_MAX_ATTEMPTS = int(os.getenv("RATE_LIMIT_IP_MAX_ATTEMPTS", 30))
    RATE_LIMIT_IP_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_IP_WINDOW_SECONDS", 900))
    RATE_LIMIT_IP_LOCKOUT_SECONDS = int(os.getenv("RATE_LIMIT_IP_LOCKOUT_SECONDS", 900))

    # (account, IP) pair dimension: the tight, fast circuit-breaker for
    # the common case -- one attacker hammering one account. Neither
    # varying the email nor varying the IP alone resets this key, since
    # it's the *combination* that's tracked; changing either one starts
    # a fresh pair-key, but the unchanged dimension keeps accumulating
    # against its own (account or IP) counter above.
    RATE_LIMIT_PAIR_MAX_ATTEMPTS = int(os.getenv("RATE_LIMIT_PAIR_MAX_ATTEMPTS", 5))
    RATE_LIMIT_PAIR_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_PAIR_WINDOW_SECONDS", 300))
    RATE_LIMIT_PAIR_LOCKOUT_SECONDS = int(os.getenv("RATE_LIMIT_PAIR_LOCKOUT_SECONDS", 300))

    # Progressive escalation, account dimension only: each time the same
    # account's lockout is re-triggered before its "strike" window
    # expires, the lockout duration actually applied is
    # RATE_LIMIT_ACCOUNT_LOCKOUT_SECONDS * (multiplier ** (strikes-1)),
    # capped at RATE_LIMIT_MAX_LOCKOUT_SECONDS. A legitimate user who
    # mistypes their password a few times, once, is unaffected -- this
    # only escalates for an account still under repeated attack across
    # multiple lockout cycles.
    RATE_LIMIT_PROGRESSIVE_MULTIPLIER = int(os.getenv("RATE_LIMIT_PROGRESSIVE_MULTIPLIER", 2))
    RATE_LIMIT_MAX_LOCKOUT_SECONDS = int(os.getenv("RATE_LIMIT_MAX_LOCKOUT_SECONDS", 3600))
    RATE_LIMIT_STRIKE_TTL_SECONDS = int(os.getenv("RATE_LIMIT_STRIKE_TTL_SECONDS", 86400))

    # Redis-unavailable behavior (app/core/rate_limit.py). Deliberately
    # NOT the same fail-open policy this service's token-revocation
    # blacklist uses (see token_revocation.py's own docstring) -- that
    # precedent is for a check that runs on every authenticated request;
    # this one exists specifically to stop credential-guessing, so
    # failing fully open on a Redis outage would silently disable the
    # control for the exact scenario (sustained attack traffic that
    # might itself be straining shared infra) it matters most in. Nor is
    # it fully closed -- see RATE_LIMIT_FALLBACK_* below -- since that
    # would make a Redis outage a total login outage, turning an
    # availability problem into an authentication one.
    RATE_LIMIT_FALLBACK_MAX_ATTEMPTS = int(os.getenv("RATE_LIMIT_FALLBACK_MAX_ATTEMPTS", 5))
    RATE_LIMIT_FALLBACK_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_FALLBACK_WINDOW_SECONDS", 300))
    # Hard cap on the number of distinct keys the in-process fallback
    # counter will track -- bounds its memory use during a prolonged
    # Redis outage under attack traffic. Deliberately small: this path
    # is degraded-mode-only, not the steady-state mechanism.
    RATE_LIMIT_FALLBACK_MAX_KEYS = int(os.getenv("RATE_LIMIT_FALLBACK_MAX_KEYS", 10000))

    # HIPAA Phase 3: MFA/TOTP challenge brute-force protection
    # (app/services/mfa_throttle_service.py). Reuses the same atomic Redis
    # primitives as the login throttle above (app/core/rate_limit.py) but
    # with its own, independently-tunable policy -- deliberately NOT the
    # same thresholds as RATE_LIMIT_* above. A TOTP code is a 6-digit
    # value (10^6 space, only ~3 valid values at once given the +-1 step
    # verification window) checked against a challenge_token that is
    # itself valid for 5 minutes and NOT single-use on a *failed* attempt
    # (only a successful verification consumes its jti -- see
    # mfa_service.verify_mfa_challenge) -- i.e. one challenge_token can be
    # resubmitted with different codes until it expires. That combination
    # calls for tighter windows and lower attempt counts than local-
    # password login gets. See docs/security-mfa-challenge-throttling.md.
    MFA_RATE_LIMIT_ENABLED = os.getenv("MFA_RATE_LIMIT_ENABLED", "true").lower() == "true"

    # Account dimension: keyed on the challenge token's own (server-
    # verified, signature-checked) user_id -- never a client-supplied
    # header. Primary defense: an attacker can rotate source IP, but not
    # the account they're trying to get past MFA for.
    MFA_RATE_LIMIT_ACCOUNT_MAX_ATTEMPTS = int(os.getenv("MFA_RATE_LIMIT_ACCOUNT_MAX_ATTEMPTS", 5))
    MFA_RATE_LIMIT_ACCOUNT_WINDOW_SECONDS = int(os.getenv("MFA_RATE_LIMIT_ACCOUNT_WINDOW_SECONDS", 300))
    MFA_RATE_LIMIT_ACCOUNT_LOCKOUT_SECONDS = int(os.getenv("MFA_RATE_LIMIT_ACCOUNT_LOCKOUT_SECONDS", 300))

    # IP dimension: secondary control only (per this PR's explicit design
    # requirement -- never rely on IP alone). Catches one source hammering
    # many different accounts' MFA challenges; deliberately higher than
    # the account threshold for the same reason RATE_LIMIT_IP_* is higher
    # than RATE_LIMIT_ACCOUNT_*: a shared/NAT'd IP can legitimately
    # produce more attempts across many real users than one account ever
    # should.
    MFA_RATE_LIMIT_IP_MAX_ATTEMPTS = int(os.getenv("MFA_RATE_LIMIT_IP_MAX_ATTEMPTS", 20))
    MFA_RATE_LIMIT_IP_WINDOW_SECONDS = int(os.getenv("MFA_RATE_LIMIT_IP_WINDOW_SECONDS", 300))
    MFA_RATE_LIMIT_IP_LOCKOUT_SECONDS = int(os.getenv("MFA_RATE_LIMIT_IP_LOCKOUT_SECONDS", 300))

    # (account, IP) pair dimension: the fast circuit-breaker for the
    # common single-attacker-single-target case.
    MFA_RATE_LIMIT_PAIR_MAX_ATTEMPTS = int(os.getenv("MFA_RATE_LIMIT_PAIR_MAX_ATTEMPTS", 3))
    MFA_RATE_LIMIT_PAIR_WINDOW_SECONDS = int(os.getenv("MFA_RATE_LIMIT_PAIR_WINDOW_SECONDS", 300))
    MFA_RATE_LIMIT_PAIR_LOCKOUT_SECONDS = int(os.getenv("MFA_RATE_LIMIT_PAIR_LOCKOUT_SECONDS", 300))

    # Progressive escalation, account dimension only -- same shape as
    # RATE_LIMIT_PROGRESSIVE_MULTIPLIER/RATE_LIMIT_MAX_LOCKOUT_SECONDS.
    # Cap is intentionally lower than the login control's 1h: recovery
    # codes remain a legitimate way for a genuinely locked-out user to
    # finish signing in during an escalated lockout (see
    # docs/security-mfa-challenge-throttling.md), so an overly long
    # account-dimension cap buys little extra security while making a
    # false-positive lockout (e.g. clock drift, a mistyped code a few
    # times) more painful than necessary.
    MFA_RATE_LIMIT_PROGRESSIVE_MULTIPLIER = int(os.getenv("MFA_RATE_LIMIT_PROGRESSIVE_MULTIPLIER", 2))
    MFA_RATE_LIMIT_MAX_LOCKOUT_SECONDS = int(os.getenv("MFA_RATE_LIMIT_MAX_LOCKOUT_SECONDS", 1800))
    MFA_RATE_LIMIT_STRIKE_TTL_SECONDS = int(os.getenv("MFA_RATE_LIMIT_STRIKE_TTL_SECONDS", 3600))

    # Redis-unavailable behavior: same hybrid fail-soft-with-bounded-
    # fallback strategy as RATE_LIMIT_FALLBACK_* above (see
    # app/core/rate_limit.py's module docstring for why full fail-open and
    # full fail-closed were both rejected there) -- re-evaluated, not
    # blindly copied, for MFA specifically: a full fail-closed control
    # (reject every MFA verification while Redis is down) was considered
    # and rejected here too, for the identical reason -- it would turn a
    # Redis outage into a total outage for every MFA-enabled user, not
    # just degrade one control. The MFA fallback thresholds are tighter
    # than the login ones, consistent with MFA_RATE_LIMIT_* above being
    # tighter than RATE_LIMIT_* throughout. Shares RATE_LIMIT_FALLBACK_MAX_KEYS'
    # single cardinality cap with the login fallback (both live in the
    # same in-process counter, app/core/rate_limit.py::_fallback) rather
    # than a second, separate bound -- explicitly documented in
    # docs/security-mfa-challenge-throttling.md as a known cross-feature
    # interaction (a burst against one can evict the other's fallback
    # state), not an oversight.
    MFA_RATE_LIMIT_FALLBACK_MAX_ATTEMPTS = int(os.getenv("MFA_RATE_LIMIT_FALLBACK_MAX_ATTEMPTS", 2))
    MFA_RATE_LIMIT_FALLBACK_WINDOW_SECONDS = int(os.getenv("MFA_RATE_LIMIT_FALLBACK_WINDOW_SECONDS", 300))

    # HIPAA Phase 1 PR2: local-password security policy
    # (app/core/password_policy.py). Applies only to POST /auth/register --
    # the only user-facing local-password-creation endpoint this service
    # has (see that module's docstring for the full discovery). Length is
    # the primary lever, not character-class rules -- see PR2's own
    # security-policy discussion for why complexity requirements are
    # deliberately not implemented.
    PASSWORD_MIN_LENGTH = int(os.getenv("PASSWORD_MIN_LENGTH", 12))
    # Generous, not a real strength constraint -- exists only to reject a
    # pathological input (e.g. someone submitting megabytes of text) before
    # it reaches bcrypt/the compromised-password check at all. Comfortably
    # above any real passphrase; not the reason long passwords are safe now
    # (see security.py's bcrypt_sha256 switch for that).
    PASSWORD_MAX_LENGTH = int(os.getenv("PASSWORD_MAX_LENGTH", 128))

    # Compromised-password checking (app/core/compromised_password.py) --
    # the Have I Been Pwned "Pwned Passwords" k-anonymity API. Only a
    # 5-character SHA-1 prefix of the password ever leaves this service;
    # see that module's docstring for the full privacy mechanism.
    PASSWORD_COMPROMISE_CHECK_ENABLED = os.getenv("PASSWORD_COMPROMISE_CHECK_ENABLED", "true").lower() == "true"
    PASSWORD_COMPROMISE_CHECK_TIMEOUT_SECONDS = float(
        os.getenv("PASSWORD_COMPROMISE_CHECK_TIMEOUT_SECONDS", 3.0)
    )
    # Deliberately NOT the default "reject registration until we can prove
    # it's clean" -- registration is a low-frequency, non-critical-path
    # operation for THIS service, but making it hard-dependent on a third
    # party's uptime introduces a new single point of failure for a brand
    # new user's very first interaction with the product, which this PR's
    # own guidance ("do not make password creation dependent on an
    # unreliable external service without an explicit policy") reads as
    # something to avoid defaulting into. The local length/blocklist
    # checks above always run regardless of this setting or provider
    # health -- this only controls the network-dependent check specifically.
    # An operator who prefers strict fail-closed behavior can set this true;
    # every skipped check is still counted in the
    # password_compromise_check_errors_total metric either way, never silent.
    PASSWORD_COMPROMISE_CHECK_FAIL_CLOSED = (
        os.getenv("PASSWORD_COMPROMISE_CHECK_FAIL_CLOSED", "false").lower() == "true"
    )

    # HIPAA Phase 1 PR3: session lifecycle hardening
    # (app/services/auth_service.py::rotate_refresh_token,
    # app/services/session_service.py). `UserSession.created_at`/
    # `last_activity_at` already existed (Phase 4 PR-A) but were only
    # ever used for display -- these two settings are what makes them
    # policy-enforcing.
    #
    # Idle timeout: how long a session may go completely unused (no
    # refresh at all) before it's rejected. Default matches the existing
    # REFRESH_TOKEN_TTL_DAYS=7 de facto behavior, so a normally-used
    # session (refreshed at least once a week) is unaffected by this PR
    # -- the actual new property is the absolute timeout below.
    SESSION_IDLE_TIMEOUT_SECONDS = int(os.getenv("SESSION_IDLE_TIMEOUT_SECONDS", 7 * 86400))
    # Absolute lifetime: hard ceiling from the session's original
    # creation, computed from `created_at` -- refreshing can never push
    # this deadline out. This is the actual gap PR3 closes: before this,
    # a continuously-refreshed session's `expires_at` slid forward on
    # every rotation and never itself expired. 30 days -- even a daily
    # user must fully re-authenticate at least monthly.
    SESSION_ABSOLUTE_TIMEOUT_SECONDS = int(os.getenv("SESSION_ABSOLUTE_TIMEOUT_SECONDS", 30 * 86400))
    # Maximum concurrent active sessions per user -- typical legitimate
    # use is browser + laptop + mobile + maybe one more workstation; 5
    # gives headroom above that without being unbounded. Reaching the
    # limit evicts the oldest active session (by created_at), not a
    # rejection of the new login -- see generate_tokens's own comment for
    # why, and the concurrent-login race-safety discussion there.
    SESSION_MAX_CONCURRENT = int(os.getenv("SESSION_MAX_CONCURRENT", 5))

    # M17 (design audit gap #9's remaining bullet: self-service API-key
    # creation gated on an active billing plan). omnibioai-billing's own
    # GET /organizations/{id}/subscription already accepts any validly-
    # signed platform JWT whose org_id claim matches -- same shared
    # signing key both services already trust -- so this needs no new
    # shared secret, just the URL to call. See
    # app/services/billing_client.py.
    BILLING_SERVICE_URL = os.getenv("BILLING_SERVICE_URL", "http://billing-service:8005")
    WORKBENCH_SERVICE_URL = os.getenv("WORKBENCH_SERVICE_URL", "http://workbench:8000")
    TENANT_PROVISIONING_SERVICE_TOKEN = os.getenv("TENANT_PROVISIONING_SERVICE_TOKEN", "")
    TENANT_PROVISIONING_TIMEOUT_SECONDS = float(os.getenv("TENANT_PROVISIONING_TIMEOUT_SECONDS", "2"))

    @property
    def DATABASE_URL(self):
        return (
            f"mysql+pymysql://{self.DB_USER}:{self.DB_PASSWORD}"
            f"@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"
        )

settings = Settings()
