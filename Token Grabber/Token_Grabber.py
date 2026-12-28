"""
Discord Token Retriever
=======================

A single-file, open-source, no-logging tool that lets a user retrieve
their OWN Discord token through a normal, first-party login.

Two retrieval methods are provided:

1. Email / password login (plus optional 2FA TOTP code).
   The token is captured directly from Discord's own auth/login response,
   so it is a fresh, stable session token (the DevTools "science" trick
   can cause Discord to rotate the token, which this avoids).

2. QR-code login (Discord's official remote-auth flow).
   The user scans a QR with the Discord mobile app, exactly like
   discord.com/login's "Login with QR Code" button.

Design guarantees:
- No logging, no telemetry, no file writes.
- All network traffic goes only to Discord's own api/gateway endpoints.
- The token lives only in memory (GUI widgets + the OS clipboard).

WARNING: this tool must only be used on accounts you own. Using a self
token with automation may violate Discord's Terms of Service.
"""

import base64
import json
import queue
import re
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

import qrcode
import requests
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
        "Install it with:  python -m pip install curl_cffi"
    ) from exc

_CFFI_ERRORS = tuple(
    getattr(cffi_requests, name)
    for name in ("RequestsError", "RequestException")
    if hasattr(cffi_requests, name)
)
NETWORK_ERRORS = (requests.RequestException,) + _CFFI_ERRORS

# The correct package is "websocket-client" (its module is also named
# "websocket"). If the legacy gevent "websocket" package is installed, it
# shadows this module and lacks create_connection, so fail fast with the fix.
try:
    from websocket import (
        create_connection,
        WebSocketException,
        WebSocketTimeoutException,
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

# Optional outbound proxy. Leave empty for no proxy. Useful only if your own
# IP has been flagged by Discord (use a clean residential proxy in that case).
PROXY = ""


def _proxies():
    """Return proxy kwargs for HTTP clients, or None when disabled."""
    return {"http": PROXY, "https": PROXY} if PROXY else None

# Discord desktop client identity (fallback values, current as of 2026-12-28).
# refresh_identity() updates these dynamically from Discord's public update
# manifest and the /app bundle. Emulating the desktop client (not Chrome) keeps
# the headers consistent with where the token actually comes from.
DISCORD_IDENTITY = {
    "client_build_number": 700817,
    "native_build_number": 101988,
    "client_version": "1.0.9275",
    "os_version": "10.0.19045",
    "os_sdk_version": "19045",
    "os_arch": "x64",
    "app_arch": "x64",
    "os_build_revision": "5737",
    "system_locale": "en-US",
    "browser_version": "44.13.2",        # Electron version
    "chrome_version": "152.0.7977.169",  # embedded Chromium version
    "release_channel": "stable",
    "os": "Windows",
    "browser": "Discord Client",
}


def _make_user_agent(identity):
    """Build the Electron desktop User-Agent from an identity dict."""
    return (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) "
        f"discord/{identity['client_version']} "
        f"Chrome/{identity['chrome_version']} "
        f"Electron/{identity['browser_version']} Safari/537.36"
    )


def _make_super_properties(identity):
    """Build the desktop client's x-super-properties JSON payload."""
    return {
        "os": identity["os"],
        "browser": identity["browser"],
        "release_channel": identity["release_channel"],
        "client_version": identity["client_version"],
        "os_version": identity["os_version"],
        "os_version_is_release": True,
        "os_sdk_version": identity["os_sdk_version"],
        "os_arch": identity["os_arch"],
        "app_arch": identity["app_arch"],
        "system_locale": identity["system_locale"],
        "has_client_mods": False,
        "client_launch_id": None,
        "browser_user_agent": _make_user_agent(identity),
        "browser_version": identity["browser_version"],
        "os_build_revision": identity["os_build_revision"],
        "client_build_number": identity["client_build_number"],
        "native_build_number": identity["native_build_number"],
        "client_event_source": None,
        "launch_signature": None,
        "client_heartbeat_session_id": None,
        "client_app_state": "focused",
    }


def _make_headers(identity):
    """Build the REST headers (UA + client hints + x-super-properties)."""
    chrome_major = identity["chrome_version"].split(".")[0]
    return {
        "content-type": "application/json",
        "user-agent": _make_user_agent(identity),
        "x-super-properties": base64.b64encode(
            json.dumps(_make_super_properties(identity)).encode()
        ).decode(),
        "sec-ch-ua": f'"Not?A_Brand";v="24", "Chromium";v="{chrome_major}"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
    }


HEADERS = _make_headers(DISCORD_IDENTITY)
USER_AGENT = _make_user_agent(DISCORD_IDENTITY)


class LoginError(Exception):
    """Raised when Discord rejects a login or another step in the flow."""


# ---------------------------------------------------------------------------
# REST helpers
# ---------------------------------------------------------------------------

def discord_login(email, password, mfa_code=None):
    """Log in with email/password and return the account token.

    The token is returned straight from Discord's own login response, which
    avoids the token-rotation problem caused by pulling a live session token
    out of the browser's DevTools.
    """
    body = {
        "login": email,
        "password": password,
        "undelete": False,
        "captcha_key": None,
        "login_source": None,
        "gift_code_sku_id": None,
    }
    try:
        response = cffi_requests.post(
            f"{API_BASE}/auth/login",
            json=body,
            headers=HEADERS,
            timeout=30,
            impersonate="chrome",
            proxies=_proxies(),
        )
    except NETWORK_ERRORS as exc:
        raise LoginError(f"Network error while logging in: {exc}") from exc

    data = _safe_json(response)
    _raise_for_captcha(data)

    if "token" in data:
        return data["token"]

    # Accounts with 2FA enabled don't return a token immediately; Discord
    # hands back a one-time ticket that must be completed with the TOTP code.
    if data.get("mfa") is True:
        ticket = data.get("ticket")
        if not mfa_code:
            raise LoginError(
                "This account has two-factor authentication (2FA) enabled. "
                "Enter the 6-digit code from your authenticator app and try again."
            )
        return _complete_mfa(ticket, mfa_code)

    message = data.get("message") or data.get("errors") or str(data)
    raise LoginError(f"Login failed: {message}")


def _complete_mfa(ticket, mfa_code):
    """Exchange a 2FA ticket + TOTP code for the account token."""
    body = {
        "code": mfa_code,
        "ticket": ticket,
        "gift_code_sku_id": None,
        "login_source": None,
    }
    try:
        response = cffi_requests.post(
            f"{API_BASE}/auth/mfa/totp",
            json=body,
            headers=HEADERS,
            timeout=30,
            impersonate="chrome",
            proxies=_proxies(),
        )
    except NETWORK_ERRORS as exc:
        raise LoginError(f"Network error during 2FA: {exc}") from exc

    data = _safe_json(response)
    _raise_for_captcha(data)

    if "token" in data:
        return data["token"]

    message = data.get("message") or data.get("errors") or str(data)
    raise LoginError(f"Two-factor authentication failed: {message}")


def get_self_user(token):
    """Return (user_dict, error_string) for a token via the @me endpoint."""
    try:
        response = cffi_requests.get(
            f"{API_BASE}/users/@me",
            headers={**HEADERS, "authorization": token},
            timeout=30,
            impersonate="chrome",
            proxies=_proxies(),
        )
    except NETWORK_ERRORS as exc:
        return None, f"Network error: {exc}"

    if response.status_code == 401:
        return None, "Invalid token (401 Unauthorized)."

    data = _safe_json(response)
    if "id" in data:
        return data, None
    return None, str(data)


def _safe_json(response):
    try:
        return response.json()
    except ValueError:
        return {}


def _raise_for_captcha(data):
    """Translate Discord's captcha-challenge responses into a clear error."""
    if "captcha_key" in data or data.get("captcha_sitekey"):
        raise LoginError(
            "Discord asked for a CAPTCHA (this usually means the current IP "
            "has been flagged). Try again later or from a different network."
        )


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


def _scrape_web_build_number():
    """Best-effort scrape of the current web client_build_number from /app.

    Discord embeds the build number in one of its JS bundles. Returns an int,
    or None if the page layout or bundle format changed.
    """
    try:
        page = cffi_requests.get(
            "https://discord.com/app",
            headers={"user-agent": USER_AGENT},
            timeout=10,
            impersonate="chrome",
            proxies=_proxies(),
        )
        page.raise_for_status()
    except NETWORK_ERRORS:
        return None

    asset_hashes = re.findall(r"/assets/([0-9A-Za-z._-]+)\.js", page.text)
    for asset_hash in reversed(asset_hashes[-3:]):
        url = f"https://discord.com/assets/{asset_hash}.js"
        try:
            bundle = cffi_requests.get(
                url, timeout=10, impersonate="chrome", proxies=_proxies()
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

    Fetches the current client_version + native_build_number from the update
    manifest and the client_build_number from the /app bundle. Any failure
    leaves the hardcoded DISCORD_IDENTITY fallback untouched.
    """
    global HEADERS, USER_AGENT

    identity = dict(DISCORD_IDENTITY)

    try:
        response = cffi_requests.get(
            "https://updates.discord.com/distributions/app/manifests/latest",
            params={
                "channel": "stable",
                "platform": "win",
                "arch": "x64",
                "install_id": "anything",
            },
            timeout=10,
            impersonate="chrome",
            proxies=_proxies(),
        )
        manifest = response.json()
        host_version = manifest.get("full", {}).get("host_version")
        if host_version and len(host_version) >= 3:
            identity["client_version"] = ".".join(str(part) for part in host_version[:3])
        native = manifest.get("metadata_version")
        if isinstance(native, int):
            identity["native_build_number"] = native
    except NETWORK_ERRORS:
        pass
    except ValueError:
        pass

    build = _scrape_web_build_number()
    if build:
        identity["client_build_number"] = build

    HEADERS = _make_headers(identity)
    USER_AGENT = _make_user_agent(identity)


def _await_token(page, timeout_seconds=300):
    """Poll Discord's page for the auth token until login completes.

    Captures the token either from a Discord auth response body (covers
    email/password, 2FA, and passkey logins) or from localStorage (needed for
    the QR remote-auth flow, whose token is decrypted client-side).
    Returns the token, or None on timeout.
    """
    captured = {}

    def on_response(response):
        if captured:
            return
        try:
            if response.request.method == "POST" and "/auth/" in response.url:
                body = response.json()
                if isinstance(body, dict) and body.get("token"):
                    captured["token"] = body["token"]
        except Exception:
            pass

    page.on("response", on_response)

    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        if captured.get("token"):
            return captured["token"]
        try:
            token = page.evaluate(
                "() => { try { return localStorage.getItem('token'); } catch (e) { return null; } }"
            )
        except Exception:
            token = None
        if token:
            return token
        page.wait_for_timeout(500)
    return None


def _browser_login(email=None, password=None):
    """Log in through a real Chromium browser and capture the token.

    Opens discord.com/login, optionally autofills credentials, then polls
    localStorage until Discord stores a token (the user finishes the login).
    Returns the token, or None on timeout/cancellation.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise LoginError(
            "Playwright is required for browser login.\n"
            "Install it with:\n"
            "  python -m pip install playwright\n"
            "  python -m playwright install chromium"
        ) from exc

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=False,
            proxy={"server": PROXY} if PROXY else None,
        )
        page = browser.new_page()
        page.goto("https://discord.com/login", wait_until="domcontentloaded")
        if email and password:
            try:
                page.fill("input[name='email']", email)
                page.fill("input[name='password']", password)
                page.click("button[type='submit']")
            except Exception:
                pass  # let the user log in manually if selectors changed

        token = _await_token(page)
        browser.close()
        return token


def _browser_qr_login():
    """Open discord.com/login for QR login and capture the token from storage."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise LoginError(
            "Playwright is required for browser QR login.\n"
            "Install it with:\n"
            "  python -m pip install playwright\n"
            "  python -m playwright install chromium"
        ) from exc

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=False,
            proxy={"server": PROXY} if PROXY else None,
        )
        page = browser.new_page()
        page.goto("https://discord.com/login", wait_until="domcontentloaded")
        try:
            page.click("text=Login with QR Code")
        except Exception:
            pass  # the user can click the QR button manually

        token = _await_token(page)
        browser.close()
        return token


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

class TokenApp:
    """Tkinter application for retrieving a user's own Discord token."""

    def __init__(self, root):
        self.root = root
        self.root.title("Discord Token Retriever")
        self.root.geometry("720x560")
        self.root.minsize(620, 480)

        # Messages from worker threads are pushed here and consumed by the
        # Tk thread via root.after polling (Tk widgets are not thread-safe).
        self.events = queue.Queue()
        self._current_token = None
        self._token_source = "login"
        self._qr_stop = threading.Event()
        self._qr_ws = None

        self._build_ui()
        self.root.after(100, self._poll_events)

    # -- UI construction ----------------------------------------------------

    def _build_ui(self):
        banner = ttk.Label(
            self.root,
            text=(
                "Retrieves ONLY your own token. Nothing is logged or saved.\n"
                "Using self tokens may violate Discord ToS - use at your own risk."
            ),
            justify="center",
            padding=(8, 8),
        )
        banner.pack(fill="x")

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self._build_login_tab(notebook)
        self._build_qr_tab(notebook)
        self._build_check_tab(notebook)

    def _build_login_tab(self, notebook):
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="Email / Password")

        self.email_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.mfa_var = tk.StringVar()
        self.login_status_var = tk.StringVar(value="Enter your credentials.")

        ttk.Label(frame, text="Email").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=self.email_var, width=46).grid(
            row=0, column=1, sticky="we", pady=4
        )

        ttk.Label(frame, text="Password").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=self.password_var, show="*", width=46).grid(
            row=1, column=1, sticky="we", pady=4
        )

        ttk.Label(frame, text="2FA code (optional)").grid(
            row=2, column=0, sticky="w", pady=4
        )
        ttk.Entry(frame, textvariable=self.mfa_var, width=12).grid(
            row=2, column=1, sticky="w", pady=4
        )

        button_row = ttk.Frame(frame)
        button_row.grid(row=3, column=0, columnspan=2, sticky="we", pady=8)
        self.login_btn = ttk.Button(
            button_row, text="Get Token", command=self._start_login
        )
        self.login_btn.pack(side="left")
        self.copy_btn = ttk.Button(
            button_row, text="Copy Token", command=self._copy_token, state="disabled"
        )
        self.copy_btn.pack(side="left", padx=8)

        ttk.Label(frame, textvariable=self.login_status_var, wraplength=560).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=4
        )

        ttk.Label(frame, text="Your token:").grid(
            row=5, column=0, columnspan=2, sticky="w", pady=(8, 2)
        )
        self.result_text = tk.Text(
            frame, height=4, wrap="word", font=("Consolas", 10), state="disabled"
        )
        self.result_text.grid(row=6, column=0, columnspan=2, sticky="nsew")

        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(6, weight=1)

    def _build_qr_tab(self, notebook):
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="QR Login")

        self.qr_status_var = tk.StringVar(
            value="Click 'Start QR Login' and scan with the Discord mobile app."
        )

        button_row = ttk.Frame(frame)
        button_row.pack(fill="x", pady=(0, 8))
        self.qr_start_btn = ttk.Button(
            button_row, text="Start QR Login", command=self._start_qr
        )
        self.qr_start_btn.pack(side="left")
        self.qr_cancel_btn = ttk.Button(
            button_row, text="Cancel", command=self._cancel_qr, state="disabled"
        )
        self.qr_cancel_btn.pack(side="left", padx=8)
        self.qr_copy_btn = ttk.Button(
            button_row, text="Copy Token", command=self._copy_token, state="disabled"
        )
        self.qr_copy_btn.pack(side="left")

        ttk.Label(frame, textvariable=self.qr_status_var, wraplength=560).pack(
            fill="x", pady=4
        )

        self.qr_text = tk.Text(
            frame, height=26, wrap="none", font=("Consolas", 9), state="disabled"
        )
        self.qr_text.pack(fill="both", expand=True, pady=(6, 0))

    def _build_check_tab(self, notebook):
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="Token Check")

        self.check_token_var = tk.StringVar()
        self.check_status_var = tk.StringVar(
            value="Paste an existing token to verify it and see the account."
        )

        ttk.Label(frame, text="Token").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=self.check_token_var, width=60).grid(
            row=0, column=1, sticky="we", pady=4
        )

        self.check_btn = ttk.Button(frame, text="Check", command=self._start_check)
        self.check_btn.grid(row=1, column=0, columnspan=2, sticky="w", pady=8)

        ttk.Label(frame, textvariable=self.check_status_var, wraplength=560).grid(
            row=2, column=0, columnspan=2, sticky="w", pady=4
        )

        frame.columnconfigure(1, weight=1)

    # -- Event loop between worker threads and the Tk thread -----------------

    def _poll_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                kind = event[0]
                if kind == "token":
                    self._show_token(event[1], event[2])
                elif kind == "error":
                    self._show_error(event[1])
                elif kind == "error_check":
                    self._show_check_error(event[1])
                elif kind == "status":
                    self._set_status(event[1], event[2])
                elif kind == "qr":
                    self._show_qr(event[1])
                elif kind == "qr_token":
                    self._show_qr_token(event[1])
                elif kind == "qr_done":
                    self._qr_finished(event[1])
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    def _set_status(self, which, text):
        if which == "login":
            self.login_status_var.set(text)
        elif which == "qr":
            self.qr_status_var.set(text)
        elif which == "check":
            self.check_status_var.set(text)
            self.check_btn.config(state="normal")

    def _show_token(self, token, source):
        self._current_token = token
        self._token_source = "login"
        self.result_text.config(state="normal")
        self.result_text.delete("1.0", "end")
        self.result_text.insert("1.0", token)
        self.result_text.config(state="disabled")
        self.login_status_var.set(
            f"Token retrieved via {source}. Click 'Copy Token' to copy it."
        )
        self.login_btn.config(state="normal")
        self.copy_btn.config(state="normal")

    def _show_error(self, message):
        self.login_status_var.set(f"Error: {message}")
        self.login_btn.config(state="normal")
        self.qr_start_btn.config(state="normal")
        self.qr_cancel_btn.config(state="disabled")
        self.check_btn.config(state="normal")

    def _show_check_error(self, message):
        self.check_status_var.set(f"Error: {message}")
        self.check_btn.config(state="normal")

    def _show_qr(self, qr_url):
        try:
            qr = qrcode.QRCode(border=2, error_correction=ERROR_CORRECT_L)
            qr.add_data(qr_url)
            qr.make(fit=True)
            matrix = qr.get_matrix()
            lines = ["".join("██" if cell else "  " for cell in row) for row in matrix]
            self.qr_text.config(state="normal")
            self.qr_text.delete("1.0", "end")
            self.qr_text.insert("1.0", "\n".join(lines))
            self.qr_text.config(state="disabled")
            self.qr_status_var.set(
                "Scan this QR code with the Discord mobile app "
                "(you must be logged in there)."
            )
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.qr_status_var.set(f"Could not render QR code: {exc}")

    def _show_qr_token(self, token):
        self._current_token = token
        self._token_source = "qr"
        self.qr_text.config(state="normal")
        self.qr_text.delete("1.0", "end")
        self.qr_text.insert("1.0", token)
        self.qr_text.config(state="disabled")
        self.qr_status_var.set("Token retrieved via QR login. Click 'Copy Token'.")
        self.qr_start_btn.config(state="normal")
        self.qr_cancel_btn.config(state="disabled")
        self.qr_copy_btn.config(state="normal")

    def _qr_finished(self, message):
        self.qr_status_var.set(message)
        self.qr_start_btn.config(state="normal")
        self.qr_cancel_btn.config(state="disabled")

    # -- Actions ------------------------------------------------------------

    def _copy_token(self):
        if not self._current_token:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._current_token)
        message = "Token copied to clipboard."
        if self._token_source == "qr":
            self.qr_status_var.set(message)
        else:
            self.login_status_var.set(message)

    def _start_login(self):
        email = self.email_var.get().strip()
        password = self.password_var.get()
        mfa = self.mfa_var.get().strip() or None

        if not email or not password:
            messagebox.showwarning("Missing fields", "Email and password are required.")
            return

        self.login_btn.config(state="disabled")
        self.login_status_var.set("Logging in...")
        threading.Thread(
            target=self._login_worker, args=(email, password, mfa), daemon=True
        ).start()

    def _login_worker(self, email, password, mfa):
        try:
            token = discord_login(email, password, mfa)
            self.events.put(("token", token, "email/password"))
        except LoginError:
            # API path blocked (CAPTCHA / flag) -> fall back to a real browser.
            self.events.put(
                ("status", "login",
                 "API login blocked - opening browser. Complete the login there.")
            )
            self._login_browser_fallback(email, password)
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(("error", f"Unexpected error: {exc}"))

    def _login_browser_fallback(self, email, password):
        try:
            token = _browser_login(email, password)
            if token:
                self.events.put(("token", token, "browser login"))
            else:
                self.events.put(("error", "Browser login timed out or was cancelled."))
        except LoginError as exc:
            self.events.put(("error", str(exc)))
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(("error", f"Browser login failed: {exc}"))

    def _start_check(self):
        token = self.check_token_var.get().strip()
        if not token:
            messagebox.showwarning("Missing token", "Paste a token to check.")
            return
        self.check_btn.config(state="disabled")
        self.check_status_var.set("Checking token...")
        threading.Thread(target=self._check_worker, args=(token,), daemon=True).start()

    def _check_worker(self, token):
        try:
            user, error = get_self_user(token)
            if error:
                self.events.put(("error_check", error))
            else:
                name = user.get("username", "?")
                disc = user.get("discriminator", "0")
                uid = user.get("id", "?")
                self.events.put(
                    ("status", "check",
                     f"Valid token for {name}#{disc} (ID: {uid}).")
                )
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(("error_check", f"Unexpected error: {exc}"))

    # -- QR actions (full implementation arrives in the QR step) -------------

    def _start_qr(self):
        self._qr_stop.clear()
        self.qr_text.config(state="normal")
        self.qr_text.delete("1.0", "end")
        self.qr_text.config(state="disabled")
        self.qr_status_var.set("Connecting to Discord remote-auth gateway...")
        self.qr_start_btn.config(state="disabled")
        self.qr_cancel_btn.config(state="normal")
        self.qr_copy_btn.config(state="disabled")
        threading.Thread(target=self._qr_worker, daemon=True).start()

    def _cancel_qr(self):
        self._qr_stop.set()
        ws = self._qr_ws
        if ws is not None:
            try:
                ws.close()
            except Exception:  # noqa: BLE001 - best-effort close
                pass
        self.qr_status_var.set("Cancelled.")
        self.qr_start_btn.config(state="normal")
        self.qr_cancel_btn.config(state="disabled")

    def _qr_worker(self):
        """Run Discord's remote-auth v2 handshake and wait for a phone scan."""
        try:
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            public_key = private_key.public_key()
            spki = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            encoded_public_key = base64.b64encode(spki).decode("utf-8")

            ws = create_connection(
                "wss://remote-auth-gateway.discord.gg/?v=2",
                origin="https://discord.com",
                header={"User-Agent": USER_AGENT},
                timeout=30,
            )
            self._qr_ws = ws
            try:
                hello = json.loads(ws.recv())
                if hello.get("op") != "hello":
                    raise LoginError("Unexpected remote-auth handshake payload.")
                heartbeat_interval = hello.get("heartbeat_interval", 41250) / 1000.0

                ws.send(
                    json.dumps({"op": "init", "encoded_public_key": encoded_public_key})
                )

                last_heartbeat = time.time()
                while not self._qr_stop.is_set():
                    ws.settimeout(0.5)
                    try:
                        raw = ws.recv()
                    except WebSocketTimeoutException:
                        raw = None

                    # Heartbeats must keep flowing while waiting for the scan,
                    # otherwise the gateway drops the connection.
                    if time.time() - last_heartbeat >= heartbeat_interval:
                        ws.send('{"op":"heartbeat"}')
                        last_heartbeat = time.time()

                    if not raw:
                        continue

                    msg = json.loads(raw)
                    op = msg.get("op")

                    if op == "nonce_proof":
                        nonce = _rsa_decrypt(private_key, msg["encrypted_nonce"])
                        proof = base64.urlsafe_b64encode(nonce).decode("utf-8").rstrip("=")
                        ws.send(json.dumps({"op": "nonce_proof", "nonce": proof}))

                    elif op == "pending_remote_init":
                        fingerprint = msg["fingerprint"]
                        self.events.put(("qr", f"https://discord.com/ra/{fingerprint}"))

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
                                f"Scanned by {username} - approve login in the Discord mobile app.",
                            )
                        )

                    elif op == "pending_login":
                        token = self._exchange_ticket(msg["ticket"], private_key)
                        self.events.put(("qr_token", token))
                        break

                    elif op == "cancel":
                        self.events.put(("status", "qr", "Login cancelled in the mobile app."))
                        self.events.put(("qr_done", "Login cancelled in the mobile app."))
                        break

                    elif op == "heartbeat_ack":
                        pass
            finally:
                self._qr_ws = None
                try:
                    ws.close()
                except Exception:  # noqa: BLE001 - best-effort close
                    pass
        except WebSocketException as exc:
            if not self._qr_stop.is_set():
                self.events.put(
                    ("status", "qr",
                     "API QR login failed - opening browser. Scan the QR there.")
                )
                self._qr_browser_fallback()
        except LoginError as exc:
            if not self._qr_stop.is_set():
                self.events.put(
                    ("status", "qr",
                     f"API QR login blocked ({exc}) - opening browser. Scan the QR there.")
                )
                self._qr_browser_fallback()
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            if not self._qr_stop.is_set():
                self.events.put(("qr_done", f"QR login failed: {exc}"))

    def _qr_browser_fallback(self):
        try:
            token = _browser_qr_login()
            if token:
                self.events.put(("qr_token", token))
            else:
                self.events.put(("qr_done", "Browser QR login timed out or was cancelled."))
        except LoginError as exc:
            self.events.put(("qr_done", str(exc)))
        except Exception as exc:  # noqa: BLE001 - surfaced to the user
            self.events.put(("qr_done", f"Browser QR login failed: {exc}"))

    def _exchange_ticket(self, ticket, private_key):
        """Exchange a remote-auth ticket for an encrypted token, then decrypt it."""
        try:
            response = cffi_requests.post(
                f"{API_BASE}/users/@me/remote-auth/login",
                json={"ticket": ticket},
                headers=HEADERS,
                timeout=30,
                impersonate="chrome",
                proxies=_proxies(),
            )
        except NETWORK_ERRORS as exc:
            raise LoginError(f"Network error during ticket exchange: {exc}") from exc

        data = _safe_json(response)
        _raise_for_captcha(data)
        if "encrypted_token" not in data:
            raise LoginError(f"Ticket exchange failed: {data}")
        return _rsa_decrypt(private_key, data["encrypted_token"]).decode("utf-8")


def main():
    # Refresh the client identity in the background so login requests use the
    # current desktop build; the hardcoded fallback is used until it finishes.
    threading.Thread(target=refresh_identity, daemon=True).start()
    root = tk.Tk()
    TokenApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
