"""Public status checks for the AXION dashboard.

Everything returned from this module is shown to anonymous visitors, so results
are built field by field from fixed strings: no upstream bodies, exception
text, identifiers or configuration values are ever copied into them.
"""

from __future__ import annotations

import hmac
import json
import os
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
DISCORD_TTL = 60.0

HEARTBEAT_MAX_AGE = 90.0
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
        self._transport = transport
        self._website_url = website_url
        self._health_url = ""
        self._heartbeat_secret = os.environ.get("AXION_HEARTBEAT_SECRET", "").strip()
        self._heartbeat: Optional[Tuple[float, bool]] = None
        self._hits: Dict[str, list] = {}
        self._hits_lock = threading.Lock()
        self._website = CachedCheck(self._check_website, WEBSITE_TTL)
        self._bot = CachedCheck(self._check_bot_credentials, DISCORD_TTL)
        self._auth = CachedCheck(self._check_auth, AUTH_TTL)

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
        return _result("online", "Health check passed.", elapsed)

    def _check_bot_credentials(self) -> Dict[str, Any]:
        if not self._bot_token:
            return _result("degraded", "Bot monitoring is not configured.", None, credentials="unknown")
        started = time.perf_counter()
        code, body = self._transport._request(
            "GET",
            "/users/@me",
            headers={"Authorization": f"Bot {self._bot_token}"},
            user_agent=DISCORD_USER_AGENT,
        )
        if code == 200:
            return _result("online", "", _elapsed_ms(started), credentials="valid")
        if code == 401:
            return _result("offline", "Discord rejected the bot's credentials.", _elapsed_ms(started),
                           credentials="rejected")
        retry_after = 0.0
        if code == 429 and isinstance(body, dict):
            try:
                retry_after = min(3600.0, float(body.get("retry_after", 0)))
            except (TypeError, ValueError):
                pass
        detail = "Discord is rate limiting the check." if code == 429 else "The Discord API could not be reached."
        return _result("degraded", detail, None, credentials="unknown", retry_after=retry_after)

    # -- Gateway heartbeat -------------------------------------------------
    @property
    def heartbeat_enabled(self) -> bool:
        return bool(self._heartbeat_secret)

    def record_heartbeat(self, authorization: str, body: Any) -> Tuple[int, Dict[str, Any]]:
        expected = f"Bearer {self._heartbeat_secret}".encode("utf-8")
        if not hmac.compare_digest(authorization.encode("utf-8", "replace"), expected):
            return 401, {"ok": False, "error": "unauthorized"}
        if not isinstance(body, dict) or not isinstance(body.get("gateway_connected"), bool):
            return 400, {"ok": False, "error": "invalid_request"}
        self._heartbeat = (time.monotonic(), body["gateway_connected"])
        return 200, {"ok": True}

    def _bot_status(self) -> Dict[str, Any]:
        """Combine the cached credential check with the bot's own heartbeat.

        A valid token says nothing about whether the bot is running, so only a
        fresh heartbeat from the bot process can report it as online.
        """
        result = self._bot.get()
        heartbeat = self._heartbeat
        fresh = heartbeat is not None and time.monotonic() - heartbeat[0] <= HEARTBEAT_MAX_AGE
        if not self.heartbeat_enabled:
            gateway = "not_monitored"
        else:
            gateway = "connected" if fresh and heartbeat[1] else "not_connected"
        result["gateway"] = gateway

        if result["credentials"] == "rejected":
            result["status"] = "offline"
        elif gateway == "connected":
            result["status"] = "online"
            result["detail"] = "The bot reports a live Gateway connection."
        elif result["credentials"] == "valid":
            if gateway == "not_monitored":
                result["status"] = "degraded"
                result["detail"] = "Discord accepts the credentials. The live connection is not verified."
            else:
                result["status"] = "offline"
                result["detail"] = "No recent Gateway connection reported by the bot."
        return result

    # -- Public snapshot ---------------------------------------------------
    def snapshot(self) -> Dict[str, Any]:
        with ThreadPoolExecutor(max_workers=3) as pool:
            website = pool.submit(self._website.get)
            bot = pool.submit(self._bot_status)
            auth = pool.submit(self._auth.get)
            services = {"website": website.result(), "discord_bot": bot.result(), "auth": auth.result()}
        return {"ok": True, "services": services}
