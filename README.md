# Discord Token Retriever

A single-file, open-source, **no-logging** tool that lets you retrieve **your own**
Discord token through a normal, first-party login.

The old method of finding your token in the browser's Developer Tools
(the `science` request's `Authorization` header) can cause Discord to **rotate**
the token. This tool avoids that problem by capturing the token **during a real
login**, so you get a fresh, stable token directly from Discord's own response.

---

## ⚠️ Important

- **Use this only on accounts you own.**
- Retrieving and using a self token can violate Discord's Terms of Service.
- This tool does **not** log, save, or send your token anywhere.
  All network traffic goes only to Discord's own API/gateway endpoints.
  The token lives only in memory and the OS clipboard.

---

## Features

| Method | Description |
| ------ | ----------- |
| **Email / Password** | Log in with your credentials and get the token from Discord's `auth/login` response. Supports accounts with 2FA (enter your 6-digit code). If Discord blocks the API login (CAPTCHA/IP flag), the app automatically opens a real browser window for you to finish the login. |
| **QR Login** | Replicates Discord's official "Login with QR Code" flow. Scan the QR with the Discord mobile app and the token is returned automatically. Falls back to a browser window if the gateway connection fails. |
| **Token Check** | Paste an existing token to verify it and see the account it belongs to. |
| **Token History** | Tokens retrieved in this session are kept in a list so you can copy any of them again (memory only — nothing is saved to disk). |

All three tabs are in one Tkinter GUI with Copy Token buttons, masked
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
3. The account (username, discriminator, ID) is shown if the token is valid.

### Configuration

- **Proxy (optional):** if Discord has flagged your IP, you can route traffic
  through a proxy by setting the `TOKEN_RETRIEVER_PROXY` environment variable
  before launching:

```powershell
$env:TOKEN_RETRIEVER_PROXY = "http://127.0.0.1:8080"
python Token_Grabber.py
```

Leave it unset for a direct connection.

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
  real Discord desktop app (with a matching TLS fingerprint via `curl_cffi`).
- **Browser fallback** → a real Chromium window (via Playwright) at
  `discord.com/login`; the token is read from the auth response or
  `localStorage` once you finish the login.

---

## Privacy

- No files are written by the tool.
- No logging, telemetry, or analytics.
- No proxy or third-party service is used.
- The token exists only in memory and the OS clipboard.

---

Green Bean — made with love and DeepSeek
