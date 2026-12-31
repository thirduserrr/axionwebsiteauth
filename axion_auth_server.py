#!/usr/bin/env python3
"""
Axion Tweaks V3 - Discord OAuth2 + Pro Role Backend Server
==========================================================
Pure Python standard library server (no Flask / requests required).

Security model
--------------
* DISCORD_CLIENT_SECRET and DISCORD_BOT_TOKEN live ONLY here on the server
  (environment variables or backend/.env). They are NEVER shipped to clients.
* Desktop app performs OAuth2 Authorization Code + PKCE (S256) and runs the
  loopback listener on http://127.0.0.1:43821/callback. It sends the one-time
  `code` + `code_verifier` to this backend.
* This backend exchanges the code with Discord using the Client Secret,
  fetches `/users/@me` with the resulting access token (authoritative identity),
  then uses the BOT token to read `GET /guilds/{guild}/members/{user_id}` and
  checks for the exact Pro role ID.
* Any `pro` / `roles` / `tier` fields sent by a client are completely IGNORED.
* Pro is granted ONLY if the user is currently a member of the guild AND has the
  exact Pro role. Leaving the server (404) or role removal -> pro=False.
* If the bot token is missing, invalid, or lacks permission, verification FAILS
  CLOSED (pro=False) with an explicit warning - Pro is never granted on error.
* Sessions are HMAC-SHA256 signed tokens bound to (Discord user ID, PC HWID,
  expiry). `/api/auth/discord/verify` re-checks live roles on every call and
  returns a refreshed session token. Logout revokes the session server-side.

Usage
-----
    py -3 backend/axion_auth_server.py --check-ids      # verify bot, guild & role IDs
    py -3 backend/axion_auth_server.py                  # serve on 127.0.0.1:8787
    py -3 backend/axion_auth_server.py --host 0.0.0.0 --port 8787
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from status_monitor import (
    CONTENT_SECURITY_POLICY,
    DASHBOARD_DIR,
    STATIC_FILES,
    TIMEOUT_SECONDS,
    StatusMonitor,
)

# ---------------------------------------------------------------------------
# Defaults (public Discord identifiers - NOT secrets)
# ---------------------------------------------------------------------------
DEFAULT_CLIENT_ID = "1587654152106942577"
DEFAULT_GUILD_ID = "1576500926879895697"
DEFAULT_PRO_ROLE_ID = "1587639388945518652"
DEFAULT_REDIRECT_URI = "http://127.0.0.1:43821/callback"
DEFAULT_DISCORD_API = "https://discord.com/api/v10"
DEFAULT_DISCORD_INVITE = "https://discord.gg/3KSwyzBcun"

BACKEND_DIR = Path(__file__).resolve().parent
ENV_FILE = BACKEND_DIR / ".env"
SESSION_SECRET_FILE = BACKEND_DIR / ".session_secret"

PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
MAX_BODY_BYTES = 16 * 1024


# ---------------------------------------------------------------------------
# Environment loading (backend ONLY - never bundled in the EXE)
# ---------------------------------------------------------------------------
def load_env_file(path: Path | str = ENV_FILE, override: bool = False) -> Dict[str, str]:
    """Load KEY=VALUE pairs from a .env file into os.environ.

    Real environment variables always win unless override=True.
    Values are never logged or returned outside this process.
    """
    loaded: Dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        return loaded
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not key:
            continue
        loaded[key] = value
        if override or key not in os.environ:
            os.environ[key] = value
    return loaded


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
@dataclass
class AuthConfig:
    client_id: str = DEFAULT_CLIENT_ID
    client_secret: str = ""
    bot_token: str = ""
    guild_id: str = DEFAULT_GUILD_ID
    pro_role_id: str = DEFAULT_PRO_ROLE_ID
    redirect_uri: str = DEFAULT_REDIRECT_URI
    discord_api_base: str = DEFAULT_DISCORD_API
    session_secret: bytes = b""
    session_ttl: int = 3600
    discord_invite: str = DEFAULT_DISCORD_INVITE
    rate_limit_exchange_per_min: int = 30
    rate_limit_verify_per_min: int = 180
    session_secret_file: Path = field(default=SESSION_SECRET_FILE)

    @classmethod
    def from_env(cls, env_file: Optional[Path | str] = ENV_FILE) -> "AuthConfig":
        if env_file is not None:
            load_env_file(env_file, override=False)
        ttl_raw = os.environ.get("AXION_SESSION_TTL", "3600").strip()
        try:
            ttl = max(60, min(86400, int(ttl_raw)))
        except ValueError:
            ttl = 3600

        secret_raw = os.environ.get("AXION_SESSION_SECRET", "").strip()
        secret_file = Path(os.environ.get("AXION_SESSION_SECRET_FILE", str(SESSION_SECRET_FILE)))
        if secret_raw:
            session_secret = secret_raw.encode("utf-8")
        elif secret_file.is_file():
            session_secret = secret_file.read_bytes().strip()
        else:
            # Local dev convenience: persist a random secret locally so restarts
            # don't invalidate sessions, with owner-only file permissions.
            session_secret = secrets.token_bytes(48)
            try:
                secret_file.write_bytes(session_secret)
                if os.name != "nt":
                    os.chmod(secret_file, 0o600)
            except Exception:
                pass

        return cls(
            client_id=os.environ.get("DISCORD_CLIENT_ID", DEFAULT_CLIENT_ID).strip(),
            client_secret=os.environ.get("DISCORD_CLIENT_SECRET", "").strip(),
            bot_token=os.environ.get("DISCORD_BOT_TOKEN", "").strip(),
            guild_id=os.environ.get("DISCORD_GUILD_ID", DEFAULT_GUILD_ID).strip(),
            pro_role_id=os.environ.get("DISCORD_PRO_ROLE_ID", DEFAULT_PRO_ROLE_ID).strip(),
            redirect_uri=os.environ.get("DISCORD_REDIRECT_URI", DEFAULT_REDIRECT_URI).strip(),
            discord_api_base=os.environ.get("DISCORD_API_BASE", DEFAULT_DISCORD_API).rstrip("/"),
            session_secret=session_secret,
            session_ttl=ttl,
            discord_invite=os.environ.get("DISCORD_INVITE_URL", DEFAULT_DISCORD_INVITE).strip(),
            rate_limit_exchange_per_min=int(os.environ.get("AXION_RATE_LIMIT_EXCHANGE", "30")),
            rate_limit_verify_per_min=int(os.environ.get("AXION_RATE_LIMIT_VERIFY", "180")),
            session_secret_file=secret_file,
        )

    def public_health(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "service": "axion-discord-auth",
            "version": 1,
            "redirect_uri": self.redirect_uri,
            "guild_configured": bool(self.guild_id),
            "pro_role_configured": bool(self.pro_role_id),
            "client_secret_configured": bool(self.client_secret),
            "bot_token_configured": bool(self.bot_token),
        }


# ---------------------------------------------------------------------------
# Discord HTTP transport (injectable for tests - no network needed in unit tests)
# ---------------------------------------------------------------------------
class DiscordTransport:
    """Real Discord REST calls over HTTPS via urllib. Overridable/mocked in tests."""

    def __init__(self, api_base: str = DEFAULT_DISCORD_API, timeout: float = 12.0,
                 opener: Optional[Callable] = None, user_agent_app: str = "AxionAuthBackend/1.0"):
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen
        self.user_agent_app = user_agent_app

    def _request(self, method: str, path_or_url: str, headers: Optional[Dict[str, str]] = None,
                 form: Optional[Dict[str, str]] = None, json_body: Optional[dict] = None,
                 user_agent: Optional[str] = None) -> Tuple[int, Any]:
        url = path_or_url if path_or_url.startswith("http") else f"{self.api_base}{path_or_url}"
        hdrs = {"User-Agent": user_agent or self.user_agent_app, "Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        elif json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with self._opener(req, timeout=self.timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                raw = resp.read(1024 * 1024)
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    body = {}
                return status, body
        except urllib.error.HTTPError as e:
            raw = b""
            try:
                raw = e.read(256 * 1024)
            except Exception:
                pass
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                body = {}
            return int(e.code), body
        except Exception as e:
            return -1, {"error": "network_error", "detail": type(e).__name__}

    def exchange_code(self, client_id: str, client_secret: str, code: str,
                      redirect_uri: str, code_verifier: str) -> Tuple[int, Dict[str, Any]]:
        status, body = self._request(
            "POST",
            "/oauth2/token",
            form={
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
        )
        return status, body if isinstance(body, dict) else {}

    def get_current_user(self, access_token: str) -> Tuple[int, Dict[str, Any]]:
        status, body = self._request(
            "GET", "/users/@me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        return status, body if isinstance(body, dict) else {}

    def get_guild_member(self, guild_id: str, user_id: str, bot_token: str) -> Tuple[int, Dict[str, Any]]:
        status, body = self._request(
            "GET",
            f"/guilds/{guild_id}/members/{user_id}",
            headers={"Authorization": f"Bot {bot_token}"},
            user_agent=f"DiscordBot ({DEFAULT_DISCORD_INVITE}, 10)",
        )
        # Handle a single short Discord rate-limit gracefully.
        if status == 429 and isinstance(body, dict):
            retry_after = float(body.get("retry_after", 0.5) or 0.5)
            if retry_after <= 2.0:
                time.sleep(max(0.05, retry_after))
                status, body = self._request(
                    "GET",
                    f"/guilds/{guild_id}/members/{user_id}",
                    headers={"Authorization": f"Bot {bot_token}"},
                    user_agent=f"DiscordBot ({DEFAULT_DISCORD_INVITE}, 10)",
                )
        return status, body if isinstance(body, dict) else {}

    # Admin / --check-ids helpers
    def get_bot_user(self, bot_token: str) -> Tuple[int, Dict[str, Any]]:
        status, body = self._request("GET", "/users/@me", headers={"Authorization": f"Bot {bot_token}"})
        return status, body if isinstance(body, dict) else {}

    def get_guild(self, guild_id: str, bot_token: str) -> Tuple[int, Dict[str, Any]]:
        status, body = self._request("GET", f"/guilds/{guild_id}", headers={"Authorization": f"Bot {bot_token}"})
        return status, body if isinstance(body, dict) else {}

    def get_guild_roles(self, guild_id: str, bot_token: str) -> Tuple[int, list]:
        status, body = self._request("GET", f"/guilds/{guild_id}/roles", headers={"Authorization": f"Bot {bot_token}"})
        return status, body if isinstance(body, list) else []


# ---------------------------------------------------------------------------
# Auth Service (core business logic, HTTP-server independent for easy testing)
# ---------------------------------------------------------------------------
class AuthService:
    def __init__(self, config: AuthConfig, transport: Optional[DiscordTransport] = None,
                 clock: Callable[[], float] = time.time):
        self.config = config
        self.transport = transport or DiscordTransport(config.discord_api_base)
        self.clock = clock
        self._lock = threading.RLock()
        self._revoked_sids: Dict[str, float] = {}
        self._rate_buckets: Dict[str, list] = {}
        self._role_cache: Dict[str, Tuple[float, bool, bool, str, str]] = {}
        # Very short cache ONLY to smooth simultaneous bursts (<=3 seconds).
        # Every verify call re-checks live state (cache <= 3s cannot keep Pro
        # alive meaningfully, and verify calls themselves bypass it by default).
        self._role_cache_ttl = 0.0

    # -- Rate limiting -----------------------------------------------------
    def _check_rate_limit(self, key: str, limit: int, window: float = 60.0) -> bool:
        now = self.clock()
        with self._lock:
            lst = [t for t in self._rate_buckets.get(key, []) if now - t < window]
            if len(lst) >= limit:
                self._rate_buckets[key] = lst
                return False
            lst.append(now)
            self._rate_buckets[key] = lst
            return True

    # -- Session tokens (HMAC-SHA256, compact JWS-like format) --------------
    def issue_session(self, user: Dict[str, Any], pro: bool, hwid: str) -> Tuple[str, int]:
        now = int(self.clock())
        exp = now + int(self.config.session_ttl)
        claims = {
            "iss": "axion-auth",
            "sub": str(user["id"]),
            "username": str(user.get("username", "")),
            "global_name": user.get("global_name") or str(user.get("username", "")),
            "avatar": user.get("avatar"),
            "pro": bool(pro),
            "hwid": str(hwid),
            "iat": now,
            "exp": exp,
            "sid": secrets.token_hex(16),
        }
        payload_part = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        sig = hmac.new(self.config.session_secret, payload_part.encode("ascii"), hashlib.sha256).digest()
        return f"{payload_part}.{_b64url_encode(sig)}", exp

    def decode_session(self, token: str, check_revoked: bool = True) -> Tuple[Optional[Dict[str, Any]], str]:
        if not isinstance(token, str) or token.count(".") != 1 or len(token) > 4096:
            return None, "invalid_session"
        payload_part, sig_part = token.split(".", 1)
        try:
            expected = hmac.new(self.config.session_secret, payload_part.encode("ascii"), hashlib.sha256).digest()
            given = _b64url_decode(sig_part)
        except Exception:
            return None, "invalid_session"
        if not hmac.compare_digest(expected, given):
            return None, "invalid_session"
        try:
            claims = json.loads(_b64url_decode(payload_part).decode("utf-8"))
        except Exception:
            return None, "invalid_session"
        if not isinstance(claims, dict) or claims.get("iss") != "axion-auth" or not claims.get("sub"):
            return None, "invalid_session"
        now = self.clock()
        try:
            exp = float(claims.get("exp", 0))
        except Exception:
            return None, "invalid_session"
        if now >= exp:
            return None, "session_expired"
        if check_revoked:
            with self._lock:
                rev_exp = self._revoked_sids.get(str(claims.get("sid", "")))
                if rev_exp is not None and rev_exp > now:
                    return None, "session_revoked"
        return claims, ""

    def revoke_session(self, token: str) -> None:
        claims, err = self.decode_session(token, check_revoked=False)
        if err == "" and claims is not None:
            with self._lock:
                self._revoked_sids[str(claims["sid"])] = float(claims["exp"])
                self._prune_locked()

    def _prune_locked(self) -> None:
        now = self.clock()
        dead = [k for k, exp in self._revoked_sids.items() if exp <= now]
        for k in dead:
            self._revoked_sids.pop(k, None)

    # -- Discord helpers ---------------------------------------------------
    @staticmethod
    def _format_user(u: Dict[str, Any]) -> Dict[str, Any]:
        uid = str(u.get("id", ""))
        username = str(u.get("username", ""))
        global_name = u.get("global_name") or username
        avatar = u.get("avatar")
        if avatar:
            ext = "gif" if str(avatar).startswith("a_") else "png"
            avatar_url = f"https://cdn.discordapp.com/avatars/{uid}/{avatar}.{ext}?size=128"
        else:
            try:
                idx = (int(uid) >> 22) % 6
            except Exception:
                idx = 0
            avatar_url = f"https://cdn.discordapp.com/embed/avatars/{idx}.png?size=128"
        return {
            "id": uid,
            "username": username,
            "global_name": str(global_name),
            "avatar": avatar,
            "avatar_url": avatar_url,
        }

    def _check_pro_role(self, user_id: str) -> Tuple[bool, bool, str, str]:
        """Return (pro, in_guild, member_status, warning).

        Fail CLOSED: any bot/API problem returns pro=False.
        """
        if not self.config.bot_token:
            return (
                False, False, "bot_not_configured",
                "Discord bot token is not configured on the auth server. Pro role verification is disabled (Free access).",
            )
        try:
            status, member = self.transport.get_guild_member(
                self.config.guild_id, str(user_id), self.config.bot_token
            )
        except Exception:
            return False, False, "check_unavailable", "Discord API unreachable while checking role. Pro is temporarily locked."

        if status == 200 and isinstance(member, dict):
            roles = [str(r) for r in member.get("roles", []) if r is not None]
            pro = self.config.pro_role_id in roles
            return pro, True, ("pro_role" if pro else "no_role"), ""
        if status == 404:
            # Not a member of the guild (never joined, kicked, or left the server).
            return False, False, "not_in_guild", ""
        if status in (401, 403):
            return (
                False, True, "bot_permission_denied",
                "The Discord bot could not read server members (invalid token or missing permission). Pro remains locked.",
            )
        return (
            False, False, "check_unavailable",
            f"Discord role check temporarily unavailable (HTTP {status}). Pro remains locked until verification succeeds.",
        )

    # -- Endpoints ---------------------------------------------------------
    def handle_exchange(self, body: Dict[str, Any], client_ip: str = "local") -> Tuple[int, Dict[str, Any]]:
        if not self._check_rate_limit(f"ex:{client_ip}", self.config.rate_limit_exchange_per_min):
            return 429, {"ok": False, "error": "rate_limited", "message": "Too many login attempts. Wait a minute and try again."}

        if not isinstance(body, dict):
            return 400, {"ok": False, "error": "invalid_request", "message": "JSON object body required."}

        code = str(body.get("code", "") or "").strip()
        verifier = str(body.get("code_verifier", "") or "").strip()
        redirect_uri = str(body.get("redirect_uri", "") or "").strip()
        hwid = str(body.get("hwid", "") or "").strip()
        # SECURITY: body.get("pro") / body.get("roles") / body.get("tier") are NEVER read.
        # Pro entitlement is decided solely by the server via Discord OAuth + Bot API.

        if not code or len(code) > 512:
            return 400, {"ok": False, "error": "invalid_code", "message": "Missing or invalid authorization code."}
        if not PKCE_VERIFIER_RE.match(verifier):
            return 400, {"ok": False, "error": "invalid_code_verifier", "message": "Invalid PKCE code_verifier."}
        if redirect_uri != self.config.redirect_uri:
            return 400, {"ok": False, "error": "invalid_redirect_uri", "message": "redirect_uri does not match the registered loopback callback."}
        if not hwid or len(hwid) < 4 or len(hwid) > 80:
            return 400, {"ok": False, "error": "invalid_hwid", "message": "Valid device HWID is required."}
        if not self.config.client_secret:
            return 503, {"ok": False, "error": "server_misconfigured", "message": "DISCORD_CLIENT_SECRET is not set on the backend."}

        try:
            status, tok = self.transport.exchange_code(
                client_id=self.config.client_id,
                client_secret=self.config.client_secret,
                code=code,
                redirect_uri=redirect_uri,
                code_verifier=verifier,
            )
        except Exception:
            return 502, {"ok": False, "error": "discord_unreachable", "message": "Could not reach Discord to exchange code."}

        if status != 200 or not isinstance(tok, dict) or not tok.get("access_token"):
            # Surface Discord's actual error for diagnosability (no secrets).
            err = str(tok.get("error", "") or "") if isinstance(tok, dict) else ""
            desc = str(tok.get("error_description", "") or "") if isinstance(tok, dict) else ""
            detail = (f"{err}: {desc}".strip(": ").strip())[:300]
            print(f"[auth] token exchange failed status={status} discord_error={detail!r}")
            if status in (400, 401):
                msg = "Discord authorization code is invalid or expired. Please click Login with Discord again."
                # Common real causes: redirect_uri not registered in Discord Portal, code reused/expired, client secret mismatch.
                if detail:
                    low = detail.lower()
                    if "redirect_uri" in low:
                        msg = "Discord rejected the login (redirect_uri mismatch). Make sure this exact redirect is added in Discord Developer Portal -> OAuth2 -> Redirects: http://127.0.0.1:43821/callback"
                    elif "invalid_grant" in low or "expired" in low or "invalid" in low:
                        msg = f"Discord login failed ({detail}). Click Login with Discord again. If it keeps happening, confirm the Discord OAuth2 redirect URI is exactly http://127.0.0.1:43821/callback and the backend CLIENT_SECRET is correct."
                    else:
                        msg = f"Discord login failed ({detail}). Please try again."
                return 400, {"ok": False, "error": "invalid_grant", "message": msg, "detail": detail}
            return 502, {"ok": False, "error": "discord_token_error", "message": f"Discord token exchange failed (HTTP {status}){(': ' + detail) if detail else ''}.", "detail": detail}

        access_token = str(tok["access_token"])
        try:
            ustatus, uinfo = self.transport.get_current_user(access_token)
        except Exception:
            return 502, {"ok": False, "error": "discord_unreachable", "message": "Could not fetch Discord profile."}

        if ustatus != 200 or not isinstance(uinfo, dict) or not uinfo.get("id"):
            if ustatus in (401, 403):
                return 401, {"ok": False, "error": "token_rejected", "message": "Discord rejected the access token. Please log in again."}
            return 502, {"ok": False, "error": "discord_user_error", "message": f"Could not read Discord profile (HTTP {ustatus})."}

        user = self._format_user(uinfo)
        pro, in_guild, member_status, warning = self._check_pro_role(user["id"])
        token, exp = self.issue_session(user, pro, hwid)
        return 200, {
            "ok": True,
            "pro": pro,
            "user": user,
            "in_guild": in_guild,
            "member_status": member_status,
            "warning": warning,
            "session_token": token,
            "expires_at": exp,
            "expires_in": int(self.config.session_ttl),
            "invite_url": self.config.discord_invite,
        }

    def handle_verify(self, body: Dict[str, Any], client_ip: str = "local") -> Tuple[int, Dict[str, Any]]:
        if not self._check_rate_limit(f"ve:{client_ip}", self.config.rate_limit_verify_per_min):
            return 429, {"ok": False, "error": "rate_limited", "message": "Too many verification requests. Please wait."}

        if not isinstance(body, dict):
            return 400, {"ok": False, "error": "invalid_request", "message": "JSON object body required."}
        token = str(body.get("session_token", "") or "")
        hwid = str(body.get("hwid", "") or "").strip()

        claims, err = self.decode_session(token)
        if err != "" or claims is None:
            msg = {
                "session_expired": "Your session expired. Please log in with Discord again.",
                "session_revoked": "This session was logged out. Please log in with Discord again.",
            }.get(err, "Session is invalid. Please log in with Discord again.")
            return 401, {"ok": False, "error": err or "invalid_session", "message": msg}

        if not hwid or hwid != str(claims.get("hwid", "")):
            return 401, {"ok": False, "error": "hwid_mismatch", "message": "Session is bound to a different device."}

        # Always re-check live role status via bot - never trust the cached claim in the token.
        pro, in_guild, member_status, warning = self._check_pro_role(str(claims["sub"]))
        user = {
            "id": str(claims["sub"]),
            "username": str(claims.get("username", "")),
            "global_name": claims.get("global_name") or str(claims.get("username", "")),
            "avatar": claims.get("avatar"),
        }
        # Rebuild avatar_url consistently
        user = self._format_user({"id": user["id"], "username": user["username"],
                                  "global_name": user["global_name"], "avatar": user["avatar"]})

        new_token, exp = self.issue_session(user, pro, hwid)
        return 200, {
            "ok": True,
            "pro": pro,
            "user": user,
            "in_guild": in_guild,
            "member_status": member_status,
            "warning": warning,
            "session_token": new_token,
            "expires_at": exp,
            "expires_in": int(self.config.session_ttl),
            "invite_url": self.config.discord_invite,
        }

    def handle_logout(self, body: Dict[str, Any], client_ip: str = "local") -> Tuple[int, Dict[str, Any]]:
        if isinstance(body, dict):
            token = str(body.get("session_token", "") or "")
            if token:
                self.revoke_session(token)
        return 200, {"ok": True}


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------
def make_handler(service: AuthService, monitor: StatusMonitor):
    class AxionAuthHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "AxionAuth/1.0"

        def log_message(self, fmt, *args):
            # Never log bodies or tokens; only method/path (no query string).
            if os.environ.get("AXION_QUIET_LOGS") == "1":
                return
            try:
                sys.stderr.write(f"[axion-auth] {self.client_address[0]} {self.command} {self.path.split('?')[0]}\n")
            except Exception:
                pass

        def _send_json(self, status: int, payload: Dict[str, Any]):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(int(status))
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command == "HEAD":
                return
            try:
                self.wfile.write(raw)
            except Exception:
                pass

        def _send_static(self, filename: str, content_type: str):
            try:
                raw = (DASHBOARD_DIR / filename).read_bytes()
            except OSError:
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            if self.command == "HEAD":
                return
            try:
                self.wfile.write(raw)
            except Exception:
                pass

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path in ("/health", "/api/health"):
                self._send_json(200, service.config.public_health())
                return
            if path in STATIC_FILES:
                self._send_static(*STATIC_FILES[path])
                return
            if path == "/api/status":
                # Railway's proxy puts the visitor's address in X-Real-IP.
                client = self.headers.get("X-Real-IP") or self.client_address[0]
                if not monitor.allow(client[:64]):
                    self._send_json(429, {"ok": False, "error": "rate_limited"})
                    return
                self._send_json(200, monitor.snapshot())
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        # Uptime monitors probe with HEAD: same status and headers as GET, no body.
        do_HEAD = do_GET

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "payload_too_large"})
                return
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid_json", "message": "Body must be valid JSON."})
                return

            ip = self.client_address[0] if self.client_address else "local"
            if path == "/api/auth/discord/exchange":
                status, out = service.handle_exchange(body, client_ip=ip)
            elif path == "/api/auth/discord/verify":
                status, out = service.handle_verify(body, client_ip=ip)
            elif path == "/api/auth/discord/logout":
                status, out = service.handle_logout(body, client_ip=ip)
            elif path == "/api/status/bot-heartbeat" and monitor.heartbeat_enabled:
                status, out = monitor.record_heartbeat(self.headers.get("Authorization", ""), body)
            else:
                status, out = 404, {"ok": False, "error": "not_found"}
            self._send_json(status, out)

    return AxionAuthHandler


class AxionHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(service: AuthService, host: str = "127.0.0.1", port: int = 8787) -> AxionHTTPServer:
    monitor = StatusMonitor(
        service.config,
        DiscordTransport(service.config.discord_api_base, timeout=TIMEOUT_SECONDS),
    )
    server = AxionHTTPServer((host, int(port)), make_handler(service, monitor))
    monitor.set_listen_address(host, server.server_address[1])
    return server


def check_ids(config: AuthConfig, transport: Optional[DiscordTransport] = None) -> bool:
    """Verify bot token, guild ID, Pro role ID and client ID via live Discord API."""
    transport = transport or DiscordTransport(config.discord_api_base)
    ok_all = True
    print("=" * 64)
    print("  Axion Discord ID & Bot Verification (live Discord API)")
    print("=" * 64)
    print(f"  Client ID (OAuth2 app): {config.client_id}")
    print(f"  Redirect URI          : {config.redirect_uri}")
    print(f"  Client Secret set     : {'YES' if config.client_secret else 'NO - set DISCORD_CLIENT_SECRET!'}")
    print(f"  Bot Token set         : {'YES' if config.bot_token else 'NO - set DISCORD_BOT_TOKEN!'}")
    if not config.client_secret:
        ok_all = False
    if not config.bot_token:
        print("\n  [!] Set DISCORD_BOT_TOKEN in backend/.env or your environment first.")
        return False

    st, bot = transport.get_bot_user(config.bot_token)
    if st == 200:
        print(f"  [OK] Bot account: {bot.get('username')} (id={bot.get('id')})")
    else:
        print(f"  [FAIL] Bot token rejected by Discord (HTTP {st}). Reset token & update .env")
        return False

    st, guild = transport.get_guild(config.guild_id, config.bot_token)
    if st == 200:
        match = str(guild.get("id")) == str(config.guild_id)
        print(f"  [{'OK' if match else 'FAIL'}] Guild: {guild.get('name')} (id={guild.get('id')}, expected {config.guild_id})")
        if not match:
            ok_all = False
    elif st == 404:
        print(f"  [FAIL] Guild {config.guild_id} not found OR the bot has NOT been invited to that server!")
        ok_all = False
    else:
        print(f"  [FAIL] Could not read guild {config.guild_id} (HTTP {st})")
        ok_all = False

    st, roles = transport.get_guild_roles(config.guild_id, config.bot_token)
    if st == 200:
        found = [r for r in roles if str(r.get("id")) == str(config.pro_role_id)]
        if found:
            r = found[0]
            print(f"  [OK] Pro Role: '{r.get('name')}' (id={r.get('id')}, position={r.get('position')})")
        else:
            print(f"  [FAIL] Role ID {config.pro_role_id} does NOT exist in guild {config.guild_id}!")
            names = ", ".join(f"{r.get('name')} ({r.get('id')})" for r in roles[:20])
            print(f"         Available roles: {names}")
            ok_all = False
    else:
        print(f"  [FAIL] Could not list guild roles (HTTP {st})")
        ok_all = False

    print("=" * 64)
    print("  ALL CHECKS PASSED - IDs verified!" if ok_all else "  SOME CHECKS FAILED - see above.")
    print("=" * 64)
    return ok_all


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Axion Discord OAuth2 + Pro Role backend server")
    # Hosting platforms commonly provide PORT. Default to 0.0.0.0 when PORT is set (container/hosted),
    # otherwise 127.0.0.1 for local development.
    env_port = os.environ.get("PORT") or os.environ.get("AXION_PORT") or "8787"
    default_host = os.environ.get("AXION_HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=int(env_port))
    parser.add_argument("--env-file", default=str(ENV_FILE))
    parser.add_argument("--check-ids", action="store_true", help="Verify bot token, guild ID and Pro role ID with Discord and exit")
    args = parser.parse_args(argv)

    config = AuthConfig.from_env(env_file=Path(args.env_file) if args.env_file else None)
    if args.check_ids:
        return 0 if check_ids(config) else 1

    service = AuthService(config)
    httpd = create_server(service, host=args.host, port=args.port)
    print("=" * 64)
    print("  Axion Tweaks V3 - Discord Auth Backend")
    print("=" * 64)
    print(f"  Listening on       : http://{args.host}:{args.port}")
    print(f"  OAuth2 Client ID   : {config.client_id}")
    print(f"  Loopback callback  : {config.redirect_uri}")
    print(f"  Guild ID           : {config.guild_id}")
    print(f"  Pro Role ID        : {config.pro_role_id}")
    print(f"  Client secret      : {'configured' if config.client_secret else 'MISSING - set DISCORD_CLIENT_SECRET!'}")
    print(f"  Bot token          : {'configured' if config.bot_token else 'MISSING - set DISCORD_BOT_TOKEN (Pro checks fail closed until set)!'}")
    print("  Endpoints          : POST /api/auth/discord/exchange | verify | logout, GET /health, GET / (status page)")
    print("=" * 64)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Axion auth backend...")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
