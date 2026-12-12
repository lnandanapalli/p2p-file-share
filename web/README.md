# Browser client (share.nlpdf.site)

Send a file or a piece of text (a link, a password, a note) from one browser to another with a short code, nothing to install. This is a separate app from `p2p.py` / `p2p.ps1` (they don't talk to each other); it only shares the relay in `../relay`.

1. The sender opens the page, picks **Files** or **Text** in the bar at the top, chooses a file or types the text, and gets a code like `482193-apple-cactus-jungle` (plus a **Copy link** button: the link opens the receive page with the code filled in).
2. The receiver opens the page, enters the code (or opens the link). A file is offered first (name and size) and, once accepted, arrives as a normal browser download; text appears on the page, ready to copy.
3. It goes **directly between the two browsers** (WebRTC). If that isn't possible, the transfer stops with an explanation; it goes **through the relay** only when either side turns on "Use relay". Either way it is end-to-end encrypted.

Plain HTML and JavaScript: no frameworks, no npm, no third-party code. The container is a small Go server with no dependencies either.

## How it works

| Step | What happens |
|---|---|
| Meet | Both browsers poll the relay mailbox picked by the code's **number** (not secret). |
| Verify the code | **SPAKE2** (RFC 9382, RFC 3526 2048-bit group) with the code's **words** as the password, plus key confirmation. A wrong code stops both sides. The relay only ever sees data derived from the number, so it can't test guesses offline; an attacker gets one live guess (about 1 in a billion). |
| Connect | The WebRTC offer/answer is sent **encrypted under the SPAKE2 key**. That ties WebRTC's own encryption (DTLS) to the code, so the relay can't sit in the middle. The **sender** decides: WebRTC if its data channel opens within 10 s; the relay only if either side asked for it; otherwise both stop. It tells the receiver, so both always agree. |
| Transfer | Every message is encrypted with **AES-GCM** (separate key per direction), numbered and acknowledged, over whichever transport was chosen. The receiver accepts or declines first, and confirms when the file is saved. Over WebRTC the data channel is already reliable, so nothing is resent; over the relay, messages are resent only after everything queued has actually left the browser, so a slow uplink doesn't trigger resends of data that was never lost. |

**Use relay** (a switch on either side, off by default) skips WebRTC: the other side then never learns your IP address. WebRTC normally reveals each side's IP address to the other, as any direct connection does.

**Relay limits.** The relay carries files up to **120 MB** (512 MB per network per month, plus a monthly total; see `../relay/README.md`). The page refuses a bigger file with "Use relay" on before showing a code; if the receiver turns on "Use relay", a file over 120 MB is stopped before any data moves, with an explanation on both pages; and if the relay refuses data mid-transfer (HTTP 403), both pages stop and say why.

There is no TURN server and no automatic fallback: relayed bytes cost the operator money, so the relay is used only when a user asks for it with "Use relay".

## Deploying

Runs as a container on the same App Service plan as the relay (one Linux plan can host any number of apps). Pushes to `main` publish both images to GitHub Container Registry and can deploy them; see [docs/deployment.md](../docs/deployment.md).

### 1. Relay

The relay must allow this site's origin. It reads `RELAY_ALLOWED_ORIGINS` (comma-separated), which defaults to `https://share.nlpdf.site`. If that's your domain, nothing to set; otherwise add it as an App Service app setting on the relay, e.g. `RELAY_ALLOWED_ORIGINS=https://share.nlpdf.site`.

### 2. This site

`Dockerfile` builds a tiny image (a static Go binary on `scratch`, like the relay). The binary contains the files in `site/` and serves them with security headers, including a Content-Security-Policy that only lets the page talk to itself and the relay.

    docker build --platform linux/amd64 -t p2pweb .
    docker run -p 8080:8080 p2pweb

On App Service: create a second Web App (container, Linux) on the existing plan from this image, then

- set `WEBSITES_PORT=8080`,
- add `share.nlpdf.site` as a custom domain with a managed certificate (the page must be served over HTTPS),
- optionally set the health check path to `/healthz`.

Settings (App Service app settings / environment variables):

| Variable | Default | Purpose |
|---|---|---|
| `RELAY_URL` | `https://relay.nlpdf.site` | The relay. Written into `config.js` and the page's Content-Security-Policy, so changing it needs no rebuild. |
| `WEB_ADDR` | `:8080` | Listen address |

Files are revalidated on every load (cheap `304`s), so a new deployment takes effect immediately.

## Browser support

Written for current Chrome, Edge, Firefox and Safari (it uses only standard WebCrypto, WebRTC and BigInt). The automated tests ran in Chromium; try a transfer in Firefox and Safari before relying on them.

- Received files are **ordinary browser downloads**: no save dialog, they go to the Downloads folder and show up in the browser's download bar. In Chrome, Edge and Firefox the page streams the file to a small service worker (`sw.js`) that hands it to the browser's download manager as it arrives, with progress, so size isn't limited by memory. Cancelling the download in the browser cancels the transfer.
- Where that isn't available (Safari, or a browser with service workers turned off), the page collects the file in memory and starts the download when it is complete. Very large files (several GB) may fail there; the page warns above 1 GB.
- Text (up to 1 MB) is shown on the receiver's page; nothing is downloaded.
- Keep both pages open until the transfer finishes. Its timers run in a Web Worker so a background tab isn't slowed down, but phones may pause a browser that isn't on screen, so keep it in front there. A dropped transfer can't be resumed; send it again.

## Files

| File | Purpose |
|---|---|
| `site/index.html` | The page |
| `site/styles.css` | Its styles (light and dark, desktop and phone) |
| `site/app.js` | Page logic |
| `site/session.js` | One send/receive: rendezvous, SPAKE2, WebRTC or relay, file and text protocol |
| `site/download.js` | Saving a received file as a browser download (via `sw.js`, or from memory) |
| `site/sw.js` | Service worker that streams received files to the browser's download manager |
| `site/transport.js` | Relay mailbox pipe, WebRTC pipe, and the encrypted acknowledged stream |
| `site/crypto.js` | Codes, SPAKE2, AES-GCM (WebCrypto + BigInt) |
| `site/timers.js` | Worker-based timers, so background tabs aren't slowed down |
| `site/words.js` | The 1024-word code list |
| `site/config.js` | Relay URL (replaced from `RELAY_URL` by the server) and STUN servers |
| `main.go`, `go.mod`, `Dockerfile` | The container: a small static file server with security headers |
