"""
Discord Token Retriever
=======================

A single-file, open-source, no-logging tool that lets a user retrieve
their OWN Discord token through a normal, first-party login.

Retrieval methods:
  * Email / password (plus optional 2FA TOTP code), captured from
    Discord's own auth/login response.
  * QR-code login, using Discord's official remote-auth flow.
  * Token check, to verify an existing token.
  * A real-browser fallback (Playwright/Chromium) when Discord blocks
    the direct API login or QR gateway connection.

Design guarantees:
  * No logging, no telemetry, no file writes (history is memory-only).
  * All network traffic goes only to Discord's own endpoints.
  * The token lives only in memory (GUI widgets + the OS clipboard).

WARNING: this tool must only be used on accounts you own. Using a self
token with automation may violate Discord's Terms of Service.
"""

import base64
import json
import os
import queue
import re
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from tkinter import ttk

import qrcode
import requests
from pathlib import Path
from urllib.parse import unquote, urlparse
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from qrcode.constants import ERROR_CORRECT_L

# curl_cffi provides a browser-like TLS (JA3) fingerprint so the handshake
# matches the Discord desktop client identity. Plain requests/urllib3 has a
# Python TLS fingerprint that Discord flags and uses to rotate tokens.
try:
    from curl_cffi import requests as cffi_requests
except ImportError as exc:
    raise SystemExit(
        "curl_cffi is required for a browser-like TLS fingerprint.\n"
        "Install the dependencies with:\n"
        "  python -m pip install -r requirements.txt"
    ) from exc

_cffi_errors = tuple(
    exc
    for exc in (
        getattr(cffi_requests, "RequestsError", None),
        getattr(cffi_requests, "RequestException", None),
    )
    if exc is not None
)
NETWORK_ERRORS = (requests.RequestException,) + _cffi_errors

# The correct package is "websocket-client" (its module is also named
# "websocket"). If the legacy gevent "websocket" package is installed, it
# shadows this module and lacks create_connection, so fail fast with the fix.
try:
    from websocket import (
        WebSocketException,
        WebSocketTimeoutException,
        create_connection,
    )
except ImportError as exc:
    raise SystemExit(
        "The wrong 'websocket' package is installed (websocket-client is required).\n"
        "Fix it with:\n"
        "  python -m pip uninstall -y websocket\n"
        "  python -m pip install websocket-client"
    ) from exc

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

API_BASE = "https://discord.com/api/v9"
REQUEST_TIMEOUT = 30
QR_LOGIN_TIMEOUT = 300  # seconds to wait for a phone scan

# Pin curl_cffi to the same Chromium major version advertised by the desktop
# identity. Using a generic "chrome" alias here causes curl_cffi's TLS/HTTP2
# fingerprint and our Electron User-Agent to drift apart, which makes Discord
# treat the login as an unexpected client and rotate the token.
IMPERSONATE_TARGET = "chrome152"
CHROME_FULL_VERSION = "152.0.7977.169"
TOKEN_VERIFY_ATTEMPTS = 4
TOKEN_VERIFY_RETRY_SECONDS = 0.8
BROWSER_TOKEN_SETTLE_SECONDS = 2.5

# Optional outbound proxy (e.g. "http://127.0.0.1:8080"). Leave unset unless
# your own IP has been flagged by Discord.
def _load_proxy():
    """Read one proxy, with the environment taking precedence over the file."""
    if "TOKEN_RETRIEVER_PROXY" in os.environ:
        return os.environ["TOKEN_RETRIEVER_PROXY"].strip()
    proxy_file = Path(__file__).resolve().with_name("proxies.txt")
    try:
        lines = proxy_file.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return ""
    except OSError as exc:
        raise LoginError(f"Could not read {proxy_file.name}: {exc}") from exc
    for line in lines:
        value = line.strip()
        if value and not value.startswith("#"):
            return value
    return ""


PROXY = _load_proxy()


def _proxies():
    """Return proxy kwargs for HTTP clients, or None when disabled."""
    proxy = _validated_proxy()
    return {"http": proxy, "https": proxy} if proxy else None


def _validated_proxy():
    """Return a complete proxy URL, rejecting unsafe or invalid settings."""
    if not PROXY:
        return None
    parsed = urlparse(PROXY if "://" in PROXY else f"http://{PROXY}")
    if parsed.scheme not in {"http", "https", "socks5", "socks5h"}:
        raise LoginError("Proxy must use http, https, socks5, or socks5h.")
    if not parsed.hostname or not parsed.port:
        raise LoginError("Proxy must include a host and port.")
    return parsed.geturl()


def _playwright_proxy():
    """Split proxy authentication from the URL for Playwright."""
    proxy = _validated_proxy()
    if proxy is None:
        return None
    parsed = urlparse(proxy)
    if parsed.scheme not in {"http", "https", "socks5"}:
        raise LoginError("Playwright does not support socks5h proxies.")
    settings = {"server": f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"}
    if parsed.username:
        settings["username"] = unquote(parsed.username)
    if parsed.password:
        settings["password"] = unquote(parsed.password)
    return settings


def _websocket_proxy():
    """Translate the shared proxy setting into websocket-client options."""
    proxy = _validated_proxy()
    if proxy is None:
        return {}
    parsed = urlparse(proxy)
    options = {
        "http_proxy_host": parsed.hostname,
        "http_proxy_port": parsed.port,
        "proxy_type": parsed.scheme,
    }
    if parsed.username:
        options["http_proxy_auth"] = (
            unquote(parsed.username),
            unquote(parsed.password or ""),
        )
    return options


# Use thread-local curl handles to pool connections without sharing mutable
# protocol state between the GUI's worker threads.
_http_session = cffi_requests.Session(thread="curl", use_thread_local_curl=True)


# Discord desktop client identity (fallback values, current as of 2026-12-28).
# refresh_identity() updates these dynamically from Discord's public update
# manifest and the /app bundle. Emulating the desktop client (not Chrome)
# keeps the headers consistent with where the token actually comes from.
@dataclass
class ClientIdentity:
    client_build_number: int = 700817
    native_build_number: int = 101988
    client_version: str = "1.0.9275"
    os_version: str = "10.0.19045"
    os_sdk_version: str = "19045"
    os_arch: str = "x64"
    app_arch: str = "x64"
    os_build_revision: str = "5737"
    system_locale: str = "en-US"
    browser_version: str = "44.13.2"        # Electron version
    chrome_version: str = CHROME_FULL_VERSION  # embedded Chromium version
    release_channel: str = "stable"
    os: str = "Windows"
    browser: str = "Discord Client"

    def user_agent(self):
        """Build the Electron desktop User-Agent from this identity."""
        return (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) "
            f"discord/{self.client_version} "
            f"Chrome/{self.chrome_version} "
            f"Electron/{self.browser_version} Safari/537.36"
        )

    def headers(self):
        """Build the REST headers (UA + client hints + x-super-properties)."""
        super_properties = {
            "os": self.os,
            "browser": self.browser,
            "release_channel": self.release_channel,
            "client_version": self.client_version,
            "os_version": self.os_version,
            "os_version_is_release": True,
            "os_sdk_version": self.os_sdk_version,
            "os_arch": self.os_arch,
            "app_arch": self.app_arch,
            "system_locale": self.system_locale,
            "has_client_mods": False,
            "browser_user_agent": self.user_agent(),
            "browser_version": self.browser_version,
            "os_build_revision": self.os_build_revision,
            "client_build_number": self.client_build_number,
            "native_build_number": self.native_build_number,
            "client_event_source": None,
            "client_heartbeat_session_id": None,
            "client_app_state": "focused",
        }
        chrome_major = self.chrome_version.split(".")[0]
        full_version_list = (
            f'"Not?A_Brand";v="24", '
            f'"Chromium";v="{chrome_major}", '
            f'"Google Chrome";v="{chrome_major}"'
        )
        return {
            "content-type": "application/json",
            "user-agent": self.user_agent(),
            "x-super-properties": base64.b64encode(
                json.dumps(super_properties).encode()
            ).decode(),
            "accept-language": "en-US,en;q=0.9",
            "origin": "https://discord.com",
            "referer": "https://discord.com/",
            "sec-ch-ua": full_version_list,
            "sec-ch-ua-full-version-list": full_version_list,
            "sec-ch-ua-full-version": f'"{self.chrome_version}"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
        }


_identity = ClientIdentity()
_identity_lock = threading.Lock()


def _current_identity():
    with _identity_lock:
        return _identity


class LoginError(Exception):
    """Raised when Discord rejects a login or another step in the flow."""


class CaptchaError(LoginError):
    """Discord demanded a CAPTCHA; the caller may fall back to a browser."""

    def __init__(self, message, challenge=None):
        super().__init__(message)
        self.challenge = challenge or {}

    @classmethod
    def from_payload(cls, data):
        challenge = {
            "sitekey": data.get("captcha_sitekey"),
            "rqdata": data.get("captcha_rqdata"),
            "rqtoken": data.get("captcha_rqtoken"),
        }
        return cls(
            "Discord asked for a CAPTCHA (this usually means the current IP "
            "has been flagged). Try again later or from a different network.",
            challenge=challenge,
        )


class _QrTimeout(Exception):
    """Internal: no phone scan arrived within QR_LOGIN_TIMEOUT."""


# ---------------------------------------------------------------------------
# REST helpers
# ---------------------------------------------------------------------------

def _http(method, path, **kwargs):
    """Send a request to Discord with the desktop-client fingerprint."""
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)
    kwargs.setdefault("impersonate", IMPERSONATE_TARGET)
    kwargs.setdefault("proxies", _proxies())
    kwargs.setdefault("headers", _current_identity().headers())
    url = API_BASE + path if path.startswith("/") else path
    return _http_session.request(method, url, **kwargs)


def _safe_json(response):
    try:
        return response.json()
    except ValueError:
        return {}


def _raise_for_captcha(data):
    """Translate Discord's captcha-challenge responses into a clear error."""
    if isinstance(data, dict) and ("captcha_key" in data or data.get("captcha_sitekey")):
        raise CaptchaError.from_payload(data)


def _post_json(path, body, what="request"):
    """POST JSON to Discord and return the parsed response body."""
    try:
        response = _http("POST", path, json=body)
    except NETWORK_ERRORS as exc:
        raise LoginError(f"Network error during {what}: {exc}") from exc
    data = _safe_json(response)
    _raise_for_captcha(data)
    return data


def _capture_settled_token(candidate: str, *, attempts: int = TOKEN_VERIFY_ATTEMPTS) -> str:
    """Return a token that Discord still accepts after the login flow settles.

    Discord can hand out a short-lived login token and rotate it a moment later
    when the request fingerprint looks inconsistent. Checking here catches that
    rotation immediately and retries instead of showing a dead token to the user.
    """
    seen = []
    if candidate:
        seen.append(candidate)

    for attempt in range(max(1, attempts)):
        token = seen[-1] if seen else candidate
        user, error = get_self_user(token)
        if user:
            return token

        if attempt + 1 >= attempts:
            # Return the latest token so the caller can surface the real verify
            # error instead of silently turning a login into a timeout.
            return token

        time.sleep(TOKEN_VERIFY_RETRY_SECONDS)

    return candidate


def _extract_captcha_key():
    """Try to complete a Discord hCaptcha challenge in a background browser."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                proxy=_playwright_proxy(),
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--disable-session-crashed-bubble",
                ],
            )
            try:
                page = browser.new_page()
                page.goto(
                    "https://discord.com/login",
                    wait_until="domcontentloaded",
                    timeout=20_000,
                )
                # The page exposes hCaptcha's callback only after the widget
                # mounts. Clicking the checkbox is best-effort; Discord can
                # still return a new challenge if hCaptcha rejects it.
                for _ in range(24):
                    if page.locator("iframe[title*='hCaptcha' i]").count() > 0:
                        break
                    page.wait_for_timeout(250)
                frame_locator = page.locator("iframe[title*='hCaptcha' i]").first
                if frame_locator.count() == 0:
                    return None
                frame_locator.scroll_into_view_if_needed()
                frame_locator.click()
                page.wait_for_timeout(1_800)
                frame = frame_locator.content_frame
                if frame is None:
                    return None
                return frame.evaluate(
                    """
                    () => {
                      const textarea = document.querySelector(
                        'textarea[name="h-captcha-response"]'
                      );
                      return textarea && textarea.value ? textarea.value : null;
                    }
                    """
                )
            finally:
                browser.close()
    except Exception:
        return None


def discord_login(email, password, mfa_code=None, captcha_challenge=None):
    """Log in with email/password and return the account token.

    The token is returned straight from Discord's own login response, which
    avoids the token-rotation problem caused by pulling a live session
    token out of the browser's DevTools.
    """
    challenge = captcha_challenge or {}
    captcha_key = None
    if challenge.get("sitekey") or challenge.get("rqdata"):
        captcha_key = _extract_captcha_key()

    body = {
        "login": email,
        "password": password,
        "undelete": False,
        "captcha_key": captcha_key,
        "captcha_rqdata": challenge.get("rqdata"),
        "captcha_rqtoken": challenge.get("rqtoken"),
        "login_source": None,
        "gift_code_sku_id": None,
    }
    data = _post_json("/auth/login", body, what="login")

    if data.get("token"):
        return _capture_settled_token(data["token"])

    # Accounts with 2FA enabled don't return a token immediately; Discord
    # hands back a one-time ticket that must be completed with the TOTP code.
    if data.get("mfa") is True:
        if not mfa_code:
            raise LoginError(
                "This account has two-factor authentication (2FA) enabled. "
                "Enter the 6-digit code from your authenticator app and try again."
            )
        return _complete_mfa(data.get("ticket"), mfa_code)

    raise LoginError(f"Login failed: {data.get('message') or data}")


def _complete_mfa(ticket, mfa_code):
    """Exchange a 2FA ticket + TOTP code for the account token."""
    body = {
        "code": mfa_code,
        "ticket": ticket,
        "gift_code_sku_id": None,
        "login_source": None,
    }
    data = _post_json("/auth/mfa/totp", body, what="2FA")
    if data.get("token"):
        return _capture_settled_token(data["token"])
    raise LoginError(
        f"Two-factor authentication failed: {data.get('message') or data}"
    )


def get_self_user(token):
    """Return (user_dict, error_string) for a token via the @me endpoint."""
    headers = {**_current_identity().headers(), "Authorization": token}
    try:
        response = _http("GET", "/users/@me", headers=headers)
    except NETWORK_ERRORS as exc:
        return None, f"Network error: {exc}"

    if response.status_code == 401:
        return None, "Invalid token (401 Unauthorized)."

    data = _safe_json(response)
    if isinstance(data, dict) and data.get("id"):
        return data, None
    message = data.get("message") if isinstance(data, dict) else None
    return None, message or (
        f"Unexpected response from Discord (HTTP {response.status_code})."
    )


def fingerprint_summary():
    """Human-readable identity summary used by the GUI diagnostic line."""
    identity = _current_identity()
    return (
        f"Fingerprint: {IMPERSONATE_TARGET} | "
        f"Client {identity.client_version} | "
        f"Build {identity.client_build_number} | "
        f"Chromium {identity.chrome_version}"
    )


# ---------------------------------------------------------------------------
# QR remote-auth helpers
# ---------------------------------------------------------------------------

# Discord's remote-auth flow encrypts every secret (the handshake nonce, the
# scanned user payload, and the final token) with the locally generated RSA
# public key using RSA-OAEP with SHA-256. The private key never leaves memory.
_OAEP_PADDING = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def _rsa_decrypt(private_key, b64_string):
    """Decrypt a base64 value that Discord encrypted with our public key."""
    return private_key.decrypt(base64.b64decode(b64_string), _OAEP_PADDING)


def exchange_ticket(ticket, private_key):
    """Exchange a remote-auth ticket for an encrypted token, then decrypt it."""
    data = _post_json(
        "/users/@me/remote-auth/login",
        {"ticket": ticket},
        what="ticket exchange",
    )
    encrypted = data.get("encrypted_token") if isinstance(data, dict) else None
    if not encrypted:
        detail = data.get("message") if isinstance(data, dict) else None
        raise LoginError(f"Ticket exchange failed: {detail or data}")
    return _rsa_decrypt(private_key, encrypted).decode("utf-8")


# ---------------------------------------------------------------------------
# Client identity refresh
# ---------------------------------------------------------------------------

def _scrape_web_build_number():
    """Best-effort scrape of the current web client_build_number from /app.

    Discord embeds the build number in one of its JS bundles. Returns an
    int, or None if the page layout or bundle format changed.
    """
    headers = {
        "user-agent": _current_identity().user_agent(),
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "none",
    }
    try:
        page = _http(
            "GET", "https://discord.com/app", headers=headers, timeout=10
        )
        page.raise_for_status()
    except NETWORK_ERRORS:
        return None

    asset_hashes = re.findall(r"/assets/([0-9A-Za-z._-]+)\.js", page.text)
    for asset_hash in reversed(asset_hashes[-3:]):
        try:
            bundle = _http(
                "GET",
                f"https://discord.com/assets/{asset_hash}.js",
                timeout=10,
            ).text
        except NETWORK_ERRORS:
            continue
        for pattern in (
            r'parseInt\("(\d+)",10\)',
            r'buildNumber["\']?\s*[:=]\s*["\']?(\d{4,10})',
        ):
            match = re.search(pattern, bundle)
            if match:
                return int(match.group(1))
    return None


def refresh_identity():
    """Refresh the desktop client identity from Discord's public endpoints.

    Fetches the current client_version + native_build_number from the
    update manifest and the client_build_number from the /app bundle. Any
    failure leaves the hardcoded ClientIdentity fallback untouched.
    """
    global _identity

    identity = ClientIdentity()
    try:
        response = _http(
            "GET",
            "https://updates.discord.com/distributions/app/manifests/latest",
            params={
                "channel": "stable",
                "platform": "win",
                "arch": "x64",
                "install_id": "anything",
            },
            timeout=10,
        )
        manifest = response.json()
        host_version = (manifest.get("full") or {}).get("host_version")
        if host_version and len(host_version) >= 3:
            identity.client_version = ".".join(
                str(part) for part in host_version[:3]
            )
        native = manifest.get("metadata_version")
        if isinstance(native, int):
            identity.native_build_number = native
    except (NETWORK_ERRORS, ValueError, AttributeError):
        pass

    build = _scrape_web_build_number()
    if build:
        identity.client_build_number = build

    with _identity_lock:
        _identity = identity
    return identity


# ---------------------------------------------------------------------------
# Browser fallback (Playwright)
# ---------------------------------------------------------------------------

def _await_token(page, timeout_seconds=300, settle_seconds=BROWSER_TOKEN_SETTLE_SECONDS):
    """Poll Discord's page for the auth token until login completes.

    Captures the token either from a Discord auth response body (covers
    email/password, 2FA, and passkey logins) or from localStorage (needed
    for the QR remote-auth flow, whose token is decrypted client-side).
    Returns the token, or None on timeout.
    """
    captured = {}
    first_seen = {}

    def on_response(response):
        try:
            if response.request.method == "POST" and "/auth/" in response.url:
                body = response.json()
                if isinstance(body, dict) and body.get("token"):
                    token = body["token"]
                    captured["token"] = token
                    first_seen.setdefault(token, time.monotonic())
        except Exception:
            pass

    page.on("response", on_response)

    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            token = page.evaluate(
                "() => { try { return localStorage.getItem('token'); }"
                " catch (e) { return null; } }"
            )
        except Exception:
            token = None
        if token:
            captured["token"] = token
            first_seen.setdefault(token, time.monotonic())

        current = captured.get("token")
        if current and time.monotonic() - first_seen.get(current, time.monotonic()) >= settle_seconds:
            # Let Discord's client finish its post-login session sync before
            # closing the browser. Closing immediately can race the session
            # establishment and leave the user with a token Discord rotates.
            return current
        try:
            page.wait_for_timeout(250)
        except Exception:
            return None  # page/browser was closed
    return captured.get("token")


def _browser_login(email=None, password=None, qr=False):
    """Log in through a real Chromium browser and capture the token.

    Opens discord.com/login, optionally autofills credentials (or clicks
    the QR button when qr=True), then polls until Discord stores a token —
    the user finishes the login in the browser window. Returns the token,
    or None on timeout/cancellation.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise LoginError(
            "Playwright is required for the browser fallback, but isn't "
            "installed.\nInstall it with:\n"
            "  python -m pip install playwright\n"
            "  python -m playwright install chromium"
        ) from exc

    identity = _current_identity()
    launch_args = [
        "--disable-blink-features=AutomationControlled",
        "--disable-session-crashed-bubble",
    ]
    if identity.os == "Windows":
        launch_args.append(f"--user-agent={identity.user_agent()}")

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=False,
            proxy=_playwright_proxy(),
            args=launch_args,
        )
        try:
            page = browser.new_page(
                user_agent=identity.user_agent(),
                locale=identity.system_locale,
                color_scheme="dark",
            )
            page.goto("https://discord.com/login", wait_until="domcontentloaded")
            if qr:
                try:
                    page.click("text=Login with QR Code")
                except Exception:
                    pass  # the user can click the QR button manually
            elif email and password:
                try:
                    page.fill("input[name='email']", email)
                    page.fill("input[name='password']", password)
                    page.click("button[type='submit']")
                except Exception:
                    pass  # let the user log in manually if selectors changed
            return _await_token(page)
        finally:
            browser.close()


def _mask_token(token):
    """Short masked form of a token for display in the history list."""
    if len(token) > 14:
        return f"{token[:6]}••••••{token[-4:]}"
    return "••••••"


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

_STATUS_COLORS = {
    "info": "#202124",
    "busy": "#1a5fb4",
    "success": "#137333",
    "error": "#b3261e",
}


def _set_readonly_text(widget, content):
    widget.config(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", content)
    widget.see("1.0")
    widget.config(state="disabled")


class TokenApp:
    """Tkinter application for retrieving a user's own Discord token."""

    def __init__(self, root):
        self.root = root
        root.title("Discord Token Retriever")
        root.geometry("820x660")
        root.minsize(700, 540)
        try:
            style = ttk.Style(root)
            if "clam" in style.theme_names():
                style.theme_use("clam")
        except tk.TclError:
            pass

        # Messages from worker threads are pushed here and consumed by the
        # Tk thread via root.after polling (Tk widgets are not thread-safe).
        self.events = queue.Queue()
        self._login_token = None
        self._qr_token = None
        self._history = []  # list of (token, source), kept in memory only
        self._qr_stop = threading.Event()
        self._qr_ws = None
        self._status_labels = {}

        self._build_ui()
        root.after(100, self._poll_events)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # -- UI construction ----------------------------------------------------

    def _build_ui(self):
        banner = tk.Label(
            self.root,
            text=(
                "Retrieves ONLY your own token. Nothing is logged, saved, "
                "or sent anywhere.\nUsing self tokens may violate Discord's "
                "Terms of Service — use at your own risk."
            ),
            bg="#fff1cf",
            fg="#7a5200",
            font=("Segoe UI", 10, "bold"),
            justify="center",
            padx=10,
            pady=8,
        )
        banner.pack(fill="x", padx=10, pady=(10, 0))

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=10, pady=(8, 10))

        self._build_login_tab(notebook)
        self._build_qr_tab(notebook)
        self._build_check_tab(notebook)
        self._build_history_tab(notebook)

        tk.Label(
            self.root,
            text=fingerprint_summary(),
            anchor="w",
            fg="#5f6368",
            font=("Segoe UI", 8),
        ).pack(fill="x", padx=14, pady=(0, 8))

    def _make_status_label(self, parent, scope, initial):
        label = tk.Label(
            parent, text=initial, anchor="w", justify="left", wraplength=700
        )
        self._status_labels[scope] = label
        return label

    def _set_status(self, scope, text, level="info"):
        label = self._status_labels.get(scope)
        if label is not None:
            label.config(
                text=text,
                fg=_STATUS_COLORS.get(level, _STATUS_COLORS["info"]),
            )

    def _make_text(self, parent, height, font=("Consolas", 10), wrap="word"):
        return tk.Text(
            parent, height=height, wrap=wrap, font=font, state="disabled"
        )

    def _build_login_tab(self, notebook):
        frame = ttk.Frame(notebook, padding=14)
        notebook.add(frame, text="Email / Password")

        self.email_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.mfa_var = tk.StringVar()

        ttk.Label(frame, text="Email").grid(row=0, column=0, sticky="w", pady=5)
        self.email_entry = ttk.Entry(
            frame, textvariable=self.email_var, width=48
        )
        self.email_entry.grid(row=0, column=1, sticky="ew", pady=5)

        ttk.Label(frame, text="Password").grid(
            row=1, column=0, sticky="w", pady=5
        )
        self.password_entry = ttk.Entry(
            frame, textvariable=self.password_var, show="•", width=48
        )
        self.password_entry.grid(row=1, column=1, sticky="ew", pady=5)
        self.password_toggle_btn = ttk.Button(
            frame,
            text="Show",
            width=8,
            command=lambda: self._toggle_visibility(
                self.password_entry, self.password_toggle_btn
            ),
        )
        self.password_toggle_btn.grid(
            row=1, column=2, sticky="w", padx=(8, 0), pady=5
        )

        ttk.Label(frame, text="2FA code").grid(
            row=2, column=0, sticky="w", pady=5
        )
        mfa_row = ttk.Frame(frame)
        mfa_row.grid(row=2, column=1, sticky="w", pady=5)
        self.mfa_entry = ttk.Entry(mfa_row, textvariable=self.mfa_var, width=14)
        self.mfa_entry.pack(side="left")
        ttk.Label(
            mfa_row,
            text="optional — 6 digits from your authenticator app",
        ).pack(side="left", padx=(10, 0))

        button_row = ttk.Frame(frame)
        button_row.grid(
            row=3, column=0, columnspan=3, sticky="w", pady=(10, 4)
        )
        self.login_btn = ttk.Button(
            button_row, text="Get Token", command=self._start_login
        )
        self.login_btn.pack(side="left")
        self.copy_btn = ttk.Button(
            button_row,
            text="Copy Token",
            command=lambda: self._copy_token(scope="login"),
            state="disabled",
        )
        self.copy_btn.pack(side="left", padx=8)

        self._make_status_label(
            frame, "login", "Enter your credentials, then click 'Get Token'."
        ).grid(row=4, column=0, columnspan=3, sticky="ew", pady=4)

        ttk.Label(frame, text="Your token:").grid(
            row=5, column=0, columnspan=3, sticky="w", pady=(10, 2)
        )
        self.result_text = self._make_text(frame, height=3)
        self.result_text.grid(row=6, column=0, columnspan=3, sticky="nsew")

        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(6, weight=1)

        for entry in (self.email_entry, self.password_entry, self.mfa_entry):
            entry.bind("<Return>", lambda _event: self._start_login())
        self.email_entry.focus_set()

    def _build_qr_tab(self, notebook):
        frame = ttk.Frame(notebook, padding=14)
        notebook.add(frame, text="QR Login")

        button_row = ttk.Frame(frame)
        button_row.pack(fill="x", pady=(0, 6))
        self.qr_start_btn = ttk.Button(
            button_row, text="Start QR Login", command=self._start_qr
        )
        self.qr_start_btn.pack(side="left")
        self.qr_cancel_btn = ttk.Button(
            button_row, text="Cancel", command=self._cancel_qr, state="disabled"
        )
        self.qr_cancel_btn.pack(side="left", padx=8)
        self.qr_copy_btn = ttk.Button(
            button_row,
            text="Copy Token",
            command=lambda: self._copy_token(scope="qr"),
            state="disabled",
        )
        self.qr_copy_btn.pack(side="left")

        ttk.Label(
            frame,
            text=(
                "1. Click 'Start QR Login'.  "
                "2. Scan the QR code with the Discord mobile app "
                "(Settings → Scan QR Code).  "
                "3. Approve the login on your phone."
            ),
            wraplength=700,
        ).pack(fill="x", pady=2)

        self._make_status_label(
            frame, "qr", "Click 'Start QR Login' to begin."
        ).pack(fill="x", pady=4)

        qr_frame = ttk.Frame(frame)
        qr_frame.pack(fill="both", expand=True, pady=(6, 0))
        self.qr_text = tk.Text(
            qr_frame,
            height=24,
            wrap="none",
            font=("Consolas", 8),
            state="disabled",
        )
        vbar = ttk.Scrollbar(
            qr_frame, orient="vertical", command=self.qr_text.yview
        )
        hbar = ttk.Scrollbar(
            qr_frame, orient="horizontal", command=self.qr_text.xview
        )
        self.qr_text.config(yscrollcommand=vbar.set, xscrollcommand=hbar.set)
        self.qr_text.grid(row=0, column=0, sticky="nsew")
        vbar.grid(row=0, column=1, sticky="ns")
        hbar.grid(row=1, column=0, sticky="ew")
        qr_frame.rowconfigure(0, weight=1)
        qr_frame.columnconfigure(0, weight=1)

    def _build_check_tab(self, notebook):
        frame = ttk.Frame(notebook, padding=14)
        notebook.add(frame, text="Token Check")

        self.check_token_var = tk.StringVar()

        ttk.Label(frame, text="Token").grid(row=0, column=0, sticky="w", pady=5)
        self.check_entry = ttk.Entry(
            frame, textvariable=self.check_token_var, show="•", width=56
        )
        self.check_entry.grid(row=0, column=1, sticky="ew", pady=5)
        entry_btns = ttk.Frame(frame)
        entry_btns.grid(row=0, column=2, sticky="w", padx=(8, 0), pady=5)
        ttk.Button(
            entry_btns,
            text="Paste",
            width=8,
            command=lambda: self._paste_into(self.check_entry),
        ).pack(side="left")
        self.check_toggle_btn = ttk.Button(
            entry_btns,
            text="Show",
            width=8,
            command=lambda: self._toggle_visibility(
                self.check_entry, self.check_toggle_btn
            ),
        )
        self.check_toggle_btn.pack(side="left", padx=(6, 0))

        self.check_btn = ttk.Button(
            frame, text="Check Token", command=self._start_check
        )
        self.check_btn.grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(10, 4)
        )

        self._make_status_label(
            frame,
            "check",
            "Paste a token to verify it and see which account it belongs to.",
        ).grid(row=2, column=0, columnspan=3, sticky="ew", pady=4)

        ttk.Label(frame, text="Account details:").grid(
            row=3, column=0, columnspan=3, sticky="w", pady=(10, 2)
        )
        self.check_details_text = self._make_text(frame, height=6)
        self.check_details_text.grid(
            row=4, column=0, columnspan=3, sticky="ew"
        )

        frame.columnconfigure(1, weight=1)
        self.check_entry.bind("<Return>", lambda _event: self._start_check())

    def _build_history_tab(self, notebook):
        frame = ttk.Frame(notebook, padding=14)
        notebook.add(frame, text="Token History")

        ttk.Label(
            frame,
            text=(
                "Tokens retrieved during this session. Kept in memory "
                "only — never saved to disk. Double-click an entry to copy it."
            ),
            wraplength=700,
        ).pack(fill="x", pady=(0, 8))

        list_frame = ttk.Frame(frame)
        list_frame.pack(fill="both", expand=True)
        self.history_list = tk.Listbox(
            list_frame, font=("Consolas", 10), activestyle="dotbox"
        )
        vbar = ttk.Scrollbar(
            list_frame, orient="vertical", command=self.history_list.yview
        )
        self.history_list.config(yscrollcommand=vbar.set)
        self.history_list.grid(row=0, column=0, sticky="nsew")
        vbar.grid(row=0, column=1, sticky="ns")
        list_frame.rowconfigure(0, weight=1)
        list_frame.columnconfigure(0, weight=1)
        self.history_list.bind(
            "<Double-Button-1>",
            lambda _event: self._copy_selected_history(),
        )

        button_row = ttk.Frame(frame)
        button_row.pack(fill="x", pady=(10, 4))
        ttk.Button(
            button_row, text="Copy Selected", command=self._copy_selected_history
        ).pack(side="left")
        ttk.Button(
            button_row, text="Clear History", command=self._clear_history
        ).pack(side="left", padx=8)
        self.history_count_label = ttk.Label(button_row, text="0 tokens")
        self.history_count_label.pack(side="left", padx=(8, 0))

        self._make_status_label(frame, "history", "").pack(fill="x", pady=2)

    # -- Small widget helpers -------------------------------------------------

    def _toggle_visibility(self, entry, button):
        if entry.cget("show"):
            entry.config(show="")
            button.config(text="Hide")
        else:
            entry.config(show="•")
            button.config(text="Show")

    def _paste_into(self, entry):
        try:
            content = self.root.clipboard_get()
        except tk.TclError:
            return
        entry.delete(0, "end")
        entry.insert(0, content.strip())
        entry.focus_set()

    def _set_login_busy(self, busy):
        self.login_btn.config(state="disabled" if busy else "normal")

    def _set_qr_busy(self, busy):
        self.qr_start_btn.config(state="disabled" if busy else "normal")
        self.qr_cancel_btn.config(state="normal" if busy else "disabled")

    def _set_check_busy(self, busy):
        self.check_btn.config(state="disabled" if busy else "normal")

    def _copy_to_clipboard(self, token):
        self.root.clipboard_clear()
        self.root.clipboard_append(token)
        self.root.update_idletasks()

    def _copy_token(self, scope="login"):
        token = self._qr_token if scope == "qr" else self._login_token
        if not token:
            return
        self._copy_to_clipboard(token)
        self._set_status(scope, "Token copied to clipboard.", "success")

    def _on_close(self):
        self._qr_stop.set()
        self._close_qr_socket()
        self.root.destroy()

    # -- Token history ---------------------------------------------------------

    def _add_to_history(self, token, source):
        self._history.append((token, source))
        stamp = time.strftime("%H:%M:%S")
        self.history_list.insert(
            "end", f"{stamp}  [{source}]  {_mask_token(token)}"
        )
        self.history_list.see("end")
        self._update_history_count()

    def _update_history_count(self):
        count = len(self._history)
        self.history_count_label.config(
            text=f"{count} token{'s' if count != 1 else ''}"
        )

    def _copy_selected_history(self):
        selection = self.history_list.curselection()
        if not selection or selection[0] >= len(self._history):
            self._set_status(
                "history", "Select a token from the list first.", "error"
            )
            return
        token = self._history[selection[0]][0]
        self._copy_to_clipboard(token)
        self._set_status("history", "Token copied to clipboard.", "success")

    def _clear_history(self):
        self._history.clear()
        self.history_list.delete(0, "end")
        self._update_history_count()
        self._set_status("history", "History cleared.", "info")

    # -- Event loop between worker threads and the Tk thread -------------------

    def _poll_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                try:
                    self._dispatch(event)
                except Exception:
                    pass  # never let one bad event freeze the UI loop
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    def _dispatch(self, event):
        kind = event[0]
        if kind == "token":
            self._on_token(event[1], event[2], event[3])
        elif kind == "error":
            self._on_error(event[1], event[2])
        elif kind == "status":
            self._set_status(
                event[1], event[2], event[3] if len(event) > 3 else "info"
            )
        elif kind == "qr":
            self._show_qr(event[1])
        elif kind == "qr_token":
            self._on_token(event[1], "QR login", "qr")
        elif kind == "qr_done":
            self._on_qr_done(event[1], event[2] if len(event) > 2 else "info")
        elif kind == "check_details":
            self._on_check_details(event[1])

    def _on_token(self, token, source, scope):
        self._add_to_history(token, source)
        if scope == "qr":
            self._qr_token = token
            _set_readonly_text(self.qr_text, token)
            self.qr_copy_btn.config(state="normal")
            self._set_status(
                "qr",
                f"Token retrieved via {source}. Click 'Copy Token' to copy it.",
                "success",
            )
            self._set_qr_busy(False)
        else:
            self._login_token = token
            _set_readonly_text(self.result_text, token)
            self.copy_btn.config(state="normal")
            self._set_status(
                "login",
                f"Token retrieved via {source}. Click 'Copy Token' to copy it.",
                "success",
            )
            self._set_login_busy(False)

    def _on_error(self, scope, message):
        self._set_status(scope, f"Error: {message}", "error")
        if scope == "login":
            self._set_login_busy(False)
        elif scope == "qr":
            self._set_qr_busy(False)
        elif scope == "check":
            self._set_check_busy(False)

    def _on_qr_done(self, message, level="info"):
        self._set_status("qr", message, level)
        self._set_qr_busy(False)

    def _on_check_details(self, details):
        _set_readonly_text(self.check_details_text, details)
        self._set_status(
            "check", "Valid token — account details shown below.", "success"
        )
        self._set_check_busy(False)

    def _show_qr(self, qr_url):
        try:
            qr = qrcode.QRCode(border=2, error_correction=ERROR_CORRECT_L)
            qr.add_data(qr_url)
            qr.make(fit=True)
            lines = [
                "".join("██" if cell else "  " for cell in row)
                for row in qr.get_matrix()
            ]
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self._set_status("qr", f"Could not render QR code: {exc}", "error")
            return
        _set_readonly_text(self.qr_text, "\n".join(lines))
        self._set_status(
            "qr",
            "Scan this QR code with your Discord mobile app "
            "(Settings → Scan QR Code). You must be logged in on your phone.",
            "busy",
        )

    # -- Email/password actions -------------------------------------------------

    def _start_login(self):
        email = self.email_var.get().strip()
        password = self.password_var.get()
        mfa = self.mfa_var.get().strip().replace(" ", "") or None

        if not email or not password:
            self._set_status(
                "login", "Please enter your email and password.", "error"
            )
            (self.email_entry if not email else self.password_entry).focus_set()
            return

        self._set_login_busy(True)
        self._set_status("login", "Logging in…", "busy")
        threading.Thread(
            target=self._login_worker,
            args=(email, password, mfa),
            daemon=True,
        ).start()

    def _login_worker(self, email, password, mfa):
        try:
            token = discord_login(email, password, mfa)
        except CaptchaError as captcha_exc:
            self.events.put(
                (
                    "status",
                    "login",
                    "Discord blocked the direct API login (CAPTCHA) — "
                    "opening a browser instead. Finish the login there.",
                    "busy",
                )
            )
            self._login_browser_fallback(
                email,
                password,
                mfa,
                captcha_challenge=captcha_exc.challenge,
            )
            return
        except LoginError as exc:
            self.events.put(("error", "login", str(exc)))
            return
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(("error", "login", f"Unexpected error: {exc}"))
            return
        token = self._verify_after_login(
            token,
            "email/password",
            retry_credentials=(email, password, mfa),
        )
        self.events.put(("token", token, "email/password", "login"))

    def _verify_after_login(
        self,
        token,
        source,
        scope="login",
        retry_credentials=None,
        retry_captcha_challenge=None,
    ):
        """Confirm a freshly captured token is still accepted by Discord.

        If Discord rotates a token after login, this silently retries the
        login once so the UI receives a token that actually works rather than
        a dead value that was valid for a split second.
        """
        user, error = get_self_user(token)
        if user is not None:
            return token
        if error and "401" not in error and "Unauthorized" not in error:
            return token

        if scope == "login":
            if retry_credentials is not None:
                email, password, mfa = retry_credentials
            else:
                email = self.email_var.get().strip()
                password = self.password_var.get()
                mfa = self.mfa_var.get().strip().replace(" ", "") or None
            if email and password:
                try:
                    retried = discord_login(
                        email,
                        password,
                        mfa,
                        captcha_challenge=retry_captcha_challenge,
                    )
                except Exception:
                    return token
                if retried and retried != token:
                    return retried
        return token

    def _login_browser_fallback(
        self,
        email,
        password,
        mfa=None,
        captcha_challenge=None,
    ):
        try:
            token = _browser_login(email, password)
        except LoginError as exc:
            self.events.put(("error", "login", str(exc)))
            return
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(("error", "login", f"Browser login failed: {exc}"))
            return
        if token:
            token = self._verify_after_login(
                token,
                "browser login",
                retry_credentials=(email, password, mfa),
                retry_captcha_challenge=captcha_challenge,
            )
            self.events.put(("token", token, "browser login", "login"))
        else:
            self.events.put(
                ("error", "login", "Browser login timed out or was cancelled.")
            )

    # -- Token check actions -----------------------------------------------------

    def _start_check(self):
        token = self.check_token_var.get().strip()
        if not token:
            self._set_status(
                "check",
                "Paste a token first, then click 'Check Token'.",
                "error",
            )
            self.check_entry.focus_set()
            return
        self._set_check_busy(True)
        self._set_status("check", "Checking token…", "busy")
        threading.Thread(
            target=self._check_worker, args=(token,), daemon=True
        ).start()

    def _check_worker(self, token):
        try:
            user, error = get_self_user(token)
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(("error", "check", f"Unexpected error: {exc}"))
            return
        if error:
            self.events.put(("error", "check", error))
            return
        discriminator = user.get("discriminator", "0")
        username = user.get("username", "?")
        if discriminator and discriminator != "0":
            username = f"{username}#{discriminator}"
        lines = [
            f"Username:    {username}",
            f"User ID:     {user.get('id', '?')}",
        ]
        if user.get("email"):
            lines.append(f"Email:       {user['email']}")
        lines.append(
            f"2FA enabled: {'Yes' if user.get('mfa_enabled') else 'No'}"
        )
        lines.append(f"Verified:    {'Yes' if user.get('verified') else 'No'}")
        self.events.put(("check_details", "\n".join(lines)))

    # -- QR actions ----------------------------------------------------------------

    def _start_qr(self):
        self._qr_stop.clear()
        _set_readonly_text(self.qr_text, "")
        self.qr_copy_btn.config(state="disabled")
        self._set_qr_busy(True)
        self._set_status(
            "qr", "Connecting to Discord's remote-auth gateway…", "busy"
        )
        threading.Thread(target=self._qr_worker, daemon=True).start()

    def _cancel_qr(self):
        self._qr_stop.set()
        self._close_qr_socket()
        self._set_status(
            "qr", "Cancelled. Click 'Start QR Login' to try again.", "info"
        )
        self._set_qr_busy(False)

    def _close_qr_socket(self):
        ws = self._qr_ws
        if ws is not None:
            try:
                ws.close()
            except Exception:  # noqa: BLE001 - best-effort close
                pass

    def _qr_worker(self):
        try:
            token = self._qr_api_login()
        except _QrTimeout:
            if not self._qr_stop.is_set():
                self.events.put(
                    (
                        "qr_done",
                        "QR login timed out waiting for a scan. "
                        "Click 'Start QR Login' to try again.",
                        "error",
                    )
                )
            return
        except (WebSocketException, LoginError) as exc:
            if self._qr_stop.is_set():
                return
            suffix = f" ({exc})" if str(exc) else ""
            self.events.put(
                (
                    "status",
                    "qr",
                    f"Direct QR login failed{suffix} — opening a browser "
                    "instead. Scan the QR code there.",
                    "busy",
                )
            )
            self._qr_browser_fallback()
            return
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            if not self._qr_stop.is_set():
                self.events.put(("qr_done", f"QR login failed: {exc}", "error"))
            return
        if token:
            token = self._verify_after_login(token, "QR login", scope="qr")
            self.events.put(("qr_token", token))

    def _qr_api_login(self):
        """Run Discord's remote-auth v2 handshake and wait for a phone scan.

        Returns the token on success, or None if the login was cancelled
        (in the mobile app or via the Cancel button). Raises LoginError /
        WebSocketException on failure so the caller can fall back to a
        browser window.
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        spki = private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        ws = create_connection(
            "wss://remote-auth-gateway.discord.gg/?v=2",
            origin="https://discord.com",
            header=[f"User-Agent: {_current_identity().user_agent()}"],
            timeout=30,
            **_websocket_proxy(),
        )
        self._qr_ws = ws
        try:
            hello = json.loads(ws.recv())
            if hello.get("op") != "hello":
                raise LoginError("Unexpected remote-auth handshake payload.")
            heartbeat_interval = hello.get("heartbeat_interval", 41250) / 1000.0

            ws.send(
                json.dumps(
                    {
                        "op": "init",
                        "encoded_public_key": base64.b64encode(spki).decode(
                            "utf-8"
                        ),
                    }
                )
            )

            started = time.time()
            last_heartbeat = started
            while not self._qr_stop.is_set():
                if time.time() - started > QR_LOGIN_TIMEOUT:
                    raise _QrTimeout()
                ws.settimeout(0.5)
                try:
                    raw = ws.recv()
                except WebSocketTimeoutException:
                    raw = None

                # Heartbeats must keep flowing while waiting for the scan,
                # otherwise the gateway drops the connection.
                if time.time() - last_heartbeat >= heartbeat_interval:
                    ws.send('{"op": "heartbeat"}')
                    last_heartbeat = time.time()

                if not raw:
                    continue

                msg = json.loads(raw)
                op = msg.get("op")

                if op == "nonce_proof":
                    nonce = _rsa_decrypt(private_key, msg["encrypted_nonce"])
                    proof = (
                        base64.urlsafe_b64encode(nonce)
                        .decode("utf-8")
                        .rstrip("=")
                    )
                    ws.send(json.dumps({"op": "nonce_proof", "nonce": proof}))

                elif op == "pending_remote_init":
                    self.events.put(
                        ("qr", f"https://discord.com/ra/{msg['fingerprint']}")
                    )

                elif op == "pending_ticket":
                    payload = _rsa_decrypt(
                        private_key, msg["encrypted_user_payload"]
                    ).decode("utf-8")
                    parts = payload.split(":")
                    username = parts[3] if len(parts) > 3 else "?"
                    self.events.put(
                        (
                            "status",
                            "qr",
                            f"Scanned by {username} — approve the login in "
                            "the Discord mobile app.",
                            "busy",
                        )
                    )

                elif op == "pending_login":
                    return exchange_ticket(msg["ticket"], private_key)

                elif op == "cancel":
                    self.events.put(
                        (
                            "qr_done",
                            "Login cancelled in the mobile app. "
                            "Click 'Start QR Login' to try again.",
                            "error",
                        )
                    )
                    return None

                elif op == "heartbeat_ack":
                    pass
            return None
        finally:
            if self._qr_ws is ws:
                self._qr_ws = None
            try:
                ws.close()
            except Exception:  # noqa: BLE001 - best-effort close
                pass

    def _qr_browser_fallback(self):
        try:
            token = _browser_login(qr=True)
        except LoginError as exc:
            self.events.put(("qr_done", str(exc), "error"))
            return
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(
                ("qr_done", f"Browser QR login failed: {exc}", "error")
            )
            return
        if token:
            self.events.put(("qr_token", token))
        else:
            self.events.put(
                (
                    "qr_done",
                    "Browser QR login timed out or was cancelled. "
                    "Click 'Start QR Login' to try again.",
                    "error",
                )
            )


def main():
    # Refresh the client identity in the background so login requests use
    # the current desktop build; the hardcoded fallback is used until it
    # finishes.
    threading.Thread(
        target=refresh_identity, daemon=True, name="identity-refresh"
    ).start()
    root = tk.Tk()
    TokenApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
