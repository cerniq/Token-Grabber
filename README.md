# Discord Token Retriever

A single-file, open-source, **no-logging** tool that lets you retrieve **your own**
Discord token through a normal, first-party login.

The old method of finding your token in the browser's Developer Tools
(the `science` request's `Authorization` header) can cause Discord to **rotate**
the token. This tool avoids that problem by capturing the token **during a real
login**, rather than extracting it from an existing session. Discord still
controls token validity and may challenge, revoke, or rotate a token.

---

## ⚠️ Important

- **Use this only on accounts you own.**
- Retrieving and using a self token can violate Discord's Terms of Service.
- This tool does not add token logging, telemetry, or token-history files.
  Retrieved tokens live in memory and the OS clipboard when you copy them.
- Without a proxy, network traffic goes to Discord. With a proxy, credentials,
  login traffic, and potentially the token pass through that third party.
  **Only use a proxy provider you trust.**

---

## Features

| Method | Description |
| ------ | ----------- |
| **Email / Password** | Log in with your credentials and get the token from Discord's `auth/login` response. Supports accounts with 2FA (enter your 6-digit code). If Discord blocks the API login (CAPTCHA/IP flag), the app automatically opens a real browser window for you to finish the login. |
| **QR Login** | Replicates Discord's official "Login with QR Code" flow. Scan the QR with the Discord mobile app and the token is returned automatically. Falls back to a browser window if the gateway connection fails. |
| **Token Check** | Paste an existing token to verify it and see the account it belongs to. |
| **Token History** | Tokens retrieved in this session are kept in a list so you can copy any of them again (memory only — nothing is saved to disk). |

All four tabs are in one Tkinter GUI with Copy Token buttons, masked
password input, live status messages, and color-coded results.

---

## Requirements

- **Python 3.9+** (tested on Python 3.14)
- **Windows** (the client identity spoofing targets the Windows Discord desktop build; other platforms may work but are untested)
- An internet connection

### Python packages

Everything is listed in [`requirements.txt`](requirements.txt):

| Package | Used for |
| ------- | -------- |
| `requests` | Fallback HTTP requests |
| `curl_cffi` | Browser-like TLS (JA3) fingerprint so Discord doesn't flag the requests |
| `cryptography` | RSA-OAEP encryption for the QR login handshake |
| `websocket-client` | The QR remote-auth WebSocket gateway |
| `qrcode` | Rendering the login QR code as text blocks (no Pillow needed) |
| `playwright` *(optional)* | Browser fallback when Discord blocks the API login |

> `qrcode` is used without Pillow — the QR code is rendered as text blocks
> in the GUI, so no image library is required.

> `playwright` is only needed for the browser fallback. If you skip it, the
> main email/password and QR methods still work; you just won't get the
> automatic browser fallback when Discord asks for a CAPTCHA.

---

## Installation

1. Install Python 3.9 or newer (if not already installed) from
   [python.org](https://www.python.org/downloads/) — tick **"Add Python to PATH"** during setup.
2. Open a terminal in this folder.
3. Install the dependencies:

```powershell
python -m pip install -r requirements.txt
```

4. *(Optional, for the browser fallback)* Install the Playwright browser:

```powershell
python -m playwright install chromium
```

---

## Usage

Run the app:

```powershell
python Token_Grabber.py
```

### Email / Password tab

1. Enter your Discord email and password.
2. If your account has 2FA enabled, enter the 6-digit code from your
   authenticator app (leave blank otherwise).
3. Click **Get Token**.
4. The token appears in the box below — click **Copy Token** to copy it
   to the clipboard.

> If Discord asks for a CAPTCHA or blocks the API login, the app opens a
> real Chromium browser window on discord.com/login and fills in your
> credentials. Finish the login there (CAPTCHA, 2FA prompt, etc.) and the
> token is captured automatically.

### QR Login tab

1. Click **Start QR Login**.
2. A QR code appears in the window.
3. Open the Discord app on your phone, go to
   **Settings → Scan QR Code**, and scan it.
4. Approve the login on your phone.
5. The token appears automatically — click **Copy Token**.

### Token Check tab

1. Paste a token.
2. Click **Check**.
3. If the token is valid, the account details are shown: username, user ID,
   email (if the token has the `email` scope), 2FA status, and verification status.

### Token History tab

Every token retrieved during this session appears here, masked, with the
time and the method it came from. Double-click an entry (or select it and
click **Copy Selected**) to copy it again. **Clear History** empties the
list. Nothing is written to disk — history is lost when the app closes.

### Configuration

#### Proxy file

A proxy is optional. **A reputable mobile proxy is recommended** when your IP
is repeatedly flagged, because mobile carrier IPs are often better suited to
consumer login traffic than datacenter proxies. Mobile proxies do not guarantee
successful logins or stable tokens, and they do not replace CAPTCHA or 2FA.

Put **one** proxy in `proxies.txt` beside `Token_Grabber.py`. Use this format:

```text
SCHEME://USERNAME:PASSWORD@HOST:PORT
```

Examples:

```text
http://myuser:mypassword@proxy.example.com:13337
socks5h://myuser:mypassword@proxy.example.com:1080
```

For a proxy without authentication:

```text
http://HOST:PORT
socks5h://HOST:PORT
```

- Supported schemes are `http`, `https`, `socks5`, and `socks5h`. SOCKS5H
  performs DNS resolution through the proxy. Playwright fallback does not
  support the `socks5h` scheme; use `socks5` if you need that combination.
- A missing scheme defaults to HTTP, but including the scheme is recommended.
- Percent-encode special characters in credentials, such as `%40` for `@`.
- Blank lines and lines beginning with `#` are ignored. The first active line
  is used for the entire app session; additional entries are ignored.
- Restart the app after changing the file. Keep `proxies.txt` private and do
  not publish it with your credentials.

The same proxy is used for HTTP login and verification, the QR WebSocket, and
Playwright browser fallback. To override the file for one PowerShell session:

```powershell
$env:TOKEN_RETRIEVER_PROXY = "http://USERNAME:PASSWORD@HOST:PORT"
python Token_Grabber.py
```

To bypass `proxies.txt` and connect directly for that session:

```powershell
$env:TOKEN_RETRIEVER_PROXY = ""
python Token_Grabber.py
```

Remove the override when finished:

```powershell
Remove-Item Env:TOKEN_RETRIEVER_PROXY
```

With no environment override and no active proxy in `proxies.txt`, the app
connects directly.

---

## Troubleshooting

| Problem | Cause / Fix |
| ------- | ----------- |
| **Discord asked for a CAPTCHA** | The current IP is flagged by Discord. Try again later or from a different network, or install `playwright` so the browser fallback can run. |
| **"This account has 2FA enabled"** | Enter the 6-digit code from your authenticator app in the optional field. |
| **"Invalid token (401)"** in Token Check | The token is expired, revoked, or mistyped. |
| **QR login times out** | The gateway expires after a few minutes. Click **Start QR Login** again. |
| **QR login cancelled** | You cancelled the prompt in the Discord mobile app. Start again. |
| **"curl_cffi is required"** on startup | Run `python -m pip install curl_cffi`. |
| **"The wrong 'websocket' package is installed"** | Run `python -m pip uninstall -y websocket` then `python -m pip install websocket-client`. |
| **Browser fallback doesn't open** | Playwright isn't installed. Run `python -m pip install playwright` and `python -m playwright install chromium`. |
| **Invalid proxy error** | Check `SCHEME://USERNAME:PASSWORD@HOST:PORT`, include the port, and percent-encode special characters in credentials. |
| **Proxy authentication fails** | Verify the credentials with your provider. Restart the app after correcting `proxies.txt`. |
| **CAPTCHA or token rotation continues** | Try a trusted mobile proxy or another network. These network changes cannot guarantee Discord will accept a login or keep a token valid. |

---

## How it works

- **Email/password** → `POST https://discord.com/api/v9/auth/login`
  (and `/auth/mfa/totp` for 2FA) returns the token.
- **QR login** → a WebSocket connection to
  `wss://remote-auth-gateway.discord.gg/?v=2` performs Discord's
  RSA-2048 OAEP handshake, shows `https://discord.com/ra/<fingerprint>`,
  then exchanges the ticket at `POST /users/@me/remote-auth/login`
  and decrypts the token locally.
- **Token check** → `GET https://discord.com/api/v9/users/@me`.
- **Identity spoofing** → the app fetches Discord's own update manifest and
  web bundle to send the *current* desktop client build number, user agent,
  and `x-super-properties` headers, so requests look like they come from the
  real Discord desktop app. The TLS/HTTP2 fingerprint is pinned to
  `curl_cffi`'s `chrome152` profile (matching the embedded Chromium version)
  so Discord does not see a desktop User-Agent with a mismatched web TLS
  fingerprint and rotate the token after login.
- **Browser fallback** → a real Chromium window (via Playwright) at
  `discord.com/login`; the token is read from the auth response or
  `localStorage` once you finish the login, then kept open briefly while the
  session settles before the token is handed back.
- **Token settling** → login tokens are verified immediately against
  `/users/@me`; if Discord still rotates one (401), the app retries the login
  once before showing it in the GUI.
- **Connection handling** → a shared `curl_cffi` session uses thread-local
  connections. One validated proxy setting is applied consistently to HTTP,
  QR WebSockets, and browser fallback. Direct connections remain the default.

---

## Verification

The local network regression tests use mocks and do not contact Discord:

```powershell
python -m unittest -v test_network.py
```

They cover proxy-file loading, direct connections, URL and credential parsing,
WebSocket and Playwright proxy options, and shared HTTP-session use. They do
not verify live proxy connectivity or guarantee a successful Discord login.

---

## Privacy

- The app does not create token logs or token-history files. Python may write
  normal bytecode caches, and Playwright manages its own browser data.
- No logging, telemetry, or analytics.
- No proxy is used unless you configure `proxies.txt` or explicitly set
  `TOKEN_RETRIEVER_PROXY`.
- The token exists in memory and the OS clipboard when copied. Anyone with
  your token can access your account, so treat it like a password.
- A configured proxy is a third party to your connection. Your Discord
  credentials and token may be exposed to that provider.

---

Green Bean — made with love and DeepSeek & kimi
