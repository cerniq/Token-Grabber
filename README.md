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
| **Email / Password** | Log in with your credentials and get the token from Discord's `auth/login` response. Supports accounts with 2FA (enter your 6-digit code). |
| **QR Login** | Replicates Discord's official "Login with QR Code" flow. Scan the QR with the Discord mobile app and the token is returned automatically. |
| **Token Check** | Paste an existing token to verify it and see the account it belongs to. |

All three tabs are in one simple Tkinter GUI with Copy Token buttons and
clear status/error messages.

---

## Requirements

- **Python 3.9+** (tested on Python 3.14)
- The Python packages listed in [`requirements.txt`](requirements.txt):

```
requests
websocket-client
cryptography
qrcode
curl_cffi
playwright
```

> `qrcode` is used without Pillow — the QR code is rendered as text blocks
> in the GUI, so no image library is required.
>
> ⚠️ Install `websocket-client`, **not** the legacy `websocket` package.
> The legacy package shadows the correct module and breaks QR login with
> `module 'websocket' has no attribute 'create_connection'`.
>
> The browser fallback also needs Playwright's Chromium:
>
> ```powershell
> python -m playwright install chromium
> ```

---

## Installation

1. Install Python (if not already installed).
2. Open a terminal in this folder.
3. Install the dependencies:

```powershell
pip install -r requirements.txt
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
4. Click **Copy Token** to copy it to the clipboard.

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

---

## Troubleshooting

| Problem | Cause / Fix |
| ------- | ----------- |
| **Token rotates / account signed out** | Discord flagged a TLS/fingerprint mismatch. The app now uses a Chromium TLS fingerprint and falls back to a real browser; if your IP is flagged, set the optional `PROXY` constant to a clean residential proxy. |
| **Discord asked for a CAPTCHA** | The current IP is flagged by Discord. Try again later or from a different network. |
| **"This account has 2FA enabled"** | Enter the 6-digit code from your authenticator app in the optional field. |
| **"Invalid token (401)"** in Token Check | The token is expired, revoked, or mistyped. |
| **`module 'websocket' has no attribute 'create_connection'`** | The legacy `websocket` package is installed instead of `websocket-client`. Run `python -m pip uninstall -y websocket` then `python -m pip install websocket-client`. |
| **QR login times out** | The gateway expires after a few minutes. Click **Start QR Login** again. |
| **QR login cancelled** | You cancelled the prompt in the Discord mobile app. Start again. |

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

Requests identify as the **Discord desktop client** (Electron), not a browser.
The client build number, client version, and native build number are refreshed
automatically at startup from Discord's update manifest and `/app` bundle; if
that fails, the bundled fallback values in `DISCORD_IDENTITY` are used.

---

## Privacy

- No files are written by the tool.
- No logging, telemetry, or analytics.
- No proxy or third-party service is used.
- The token exists only in memory and the OS clipboard.

---

Green Bean — made with love and DeepSeek
