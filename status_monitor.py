"""Public status checks for the AXION dashboard.

Everything returned from this module is shown to anonymous visitors, so results
are built field by field from fixed strings: no upstream bodies, exception
text, identifiers or configuration values are ever copied into them.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

WEBSITE_URL = "https://axiontweaks.pages.dev/"
USER_AGENT = "AxionStatus/1.0"
# Discord requires this User-Agent shape for bot requests.
DISCORD_USER_AGENT = "DiscordBot (https://discord.gg/3KSwyzBcun, 10)"
TIMEOUT_SECONDS = 8.0

# How long each result is reused, however many visitors ask.
WEBSITE_TTL = 20.0
AUTH_TTL = 10.0
SIGNIN_TTL = 300.0

REQUESTS_PER_MINUTE = 30

DASHBOARD_DIR = Path(__file__).resolve().parent / "dashboard"
# Fixed allowlist: a request path is never turned into a file path.
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/assets/status.css": ("status.css", "text/css; charset=utf-8"),
    "/assets/status.js": ("status.js", "text/javascript; charset=utf-8"),
}
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self' data:; "
    "style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _result(status: str, detail: str, response_ms: Optional[int], **extra: Any) -> Dict[str, Any]:
    return {"status": status, "detail": detail, "response_ms": response_ms, **extra}


def _retry_after(code: int, body: Any) -> float:
    if code != 429 or not isinstance(body, dict):
        return 0.0
    try:
        return min(3600.0, float(body.get("retry_after", 0)))
    except (TypeError, ValueError):
        return 0.0


def _elapsed_ms(started: float) -> int:
    return max(1, round((time.perf_counter() - started) * 1000))


class CachedCheck:
    """Runs a check at most once per TTL; concurrent callers share the result."""

    def __init__(self, check: Callable[[], Dict[str, Any]], ttl: float):
        self._check = check
        self._ttl = ttl
        self._lock = threading.Lock()
        self._value: Optional[Dict[str, Any]] = None
        self._expires = 0.0

    def get(self) -> Dict[str, Any]:
        with self._lock:
            if self._value is None or time.monotonic() >= self._expires:
                try:
                    value = self._check()
                except Exception:
                    value = _result("degraded", "The check could not be completed.", None)
                # A check may ask for a longer pause (Discord rate limits).
                ttl = max(self._ttl, float(value.pop("retry_after", 0) or 0))
                value["checked_at"] = int(time.time())
                self._value = value
                self._expires = time.monotonic() + ttl
            return dict(self._value)


class StatusMonitor:
    def __init__(self, config: Any, transport: Any, website_url: str = WEBSITE_URL):
        self._bot_token = config.bot_token
        self._client_id = config.client_id
        self._client_secret = config.client_secret
        self._guild_id = config.guild_id
        self._pro_role_id = config.pro_role_id
        self._transport = transport
        self._website_url = website_url
        self._health_url = ""
        self._hits: Dict[str, list] = {}
        self._hits_lock = threading.Lock()
        self._website = CachedCheck(self._check_website, WEBSITE_TTL)
        self._auth = CachedCheck(self._check_auth, AUTH_TTL)
        self._signin = CachedCheck(self._check_signin, SIGNIN_TTL)

    def set_listen_address(self, host: str, port: int) -> None:
        if host in ("", "0.0.0.0"):
            host = "127.0.0.1"
        self._health_url = f"http://{host}:{port}/health"

    # -- Rate limiting -----------------------------------------------------
    def allow(self, client: str) -> bool:
        now = time.monotonic()
        with self._hits_lock:
            if len(self._hits) > 5000:
                self._hits = {k: v for k, v in self._hits.items() if now - v[-1] < 60}
                if len(self._hits) > 5000:
                    self._hits.clear()
            recent = [t for t in self._hits.get(client, []) if now - t < 60]
            allowed = len(recent) < REQUESTS_PER_MINUTE
            if allowed:
                recent.append(now)
            self._hits[client] = recent
            return allowed

    # -- Checks ------------------------------------------------------------
    def _check_website(self) -> Dict[str, Any]:
        request = urllib.request.Request(self._website_url, headers={"User-Agent": USER_AGENT})
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                response.read(1)
                return _result("online", f"Responded with HTTP {response.status}.", _elapsed_ms(started))
        except urllib.error.HTTPError as error:
            return _result("offline", f"Responded with HTTP {error.code}.", _elapsed_ms(started))
        except Exception:
            return _result("offline", "No response: the request failed or timed out.", None)

    def _check_auth(self) -> Dict[str, Any]:
        started = time.perf_counter()
        try:
            # No proxy: this request never leaves the machine.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(self._health_url, timeout=TIMEOUT_SECONDS) as response:
                health = json.loads(response.read(16 * 1024))
        except Exception:
            return _result("offline", "The health check did not respond.", None)
        elapsed = _elapsed_ms(started)
        if health.get("ok") is not True:
            return _result("offline", "The health check reported a failure.", elapsed)
        if not (health.get("client_secret_configured") and health.get("bot_token_configured")):
            return _result("degraded", "Running, but sign-in is not fully configured.", elapsed)
        signin = self._signin.get()
        return _result(signin["status"], signin["detail"], elapsed)

    def _discord(self, method: str, path: str, authorization: str = "", **kwargs: Any) -> Tuple[int, Any]:
        headers = {"Authorization": authorization} if authorization else {}
        return self._transport._request(
            method, path, headers=headers, user_agent=DISCORD_USER_AGENT, **kwargs)

    def _check_signin(self) -> Dict[str, Any]:
        """Ask Discord whether sign-in and the Pro role lookup would work."""
        basic = base64.b64encode(f"{self._client_id}:{self._client_secret}".encode()).decode()
        code, body = self._discord(
            "POST", "/oauth2/token", f"Basic {basic}",
            form={"grant_type": "client_credentials", "scope": "identify"})
        if code == 401:
            return _result("offline", "Discord rejected the sign-in credentials.", None)
        if code == 200:
            code, body = self._discord(
                "GET", f"/guilds/{self._guild_id}/roles", f"Bot {self._bot_token}")
            if code in (401, 403, 404):
                return _result("offline", "Pro role checks fail: the bot cannot read the server.", None)
            if code == 200 and isinstance(body, list):
                if not any(str(role.get("id")) == str(self._pro_role_id) for role in body):
                    return _result("degraded", "The Pro role no longer exists in the server.", None)
                return _result("online", "Discord accepts sign-in and the Pro role is readable.", None)
        return _result("degraded", "Running, but Discord could not confirm that sign-in works.", None,
                       retry_after=_retry_after(code, body))

    # -- Public snapshot ---------------------------------------------------
    def snapshot(self) -> Dict[str, Any]:
        with ThreadPoolExecutor(max_workers=2) as pool:
            website = pool.submit(self._website.get)
            auth = pool.submit(self._auth.get)
            services = {"website": website.result(), "auth": auth.result()}
        return {"ok": True, "services": services}
