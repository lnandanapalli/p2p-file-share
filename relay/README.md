# p2p relay

HTTPS relay for `p2p.py`. With the default short codes (`482193-apple-cactus-jungle`)
it is the meeting point: both sides find each other in a mailbox picked by the
number, run SPAKE2 and swap their addresses there, then (in direct mode) leave.
With `--relay` on either side the whole transfer goes through it. With
`send --long-code` and no `--relay` the client never contacts it. It is a dumb
in-memory pipe; everything is already encrypted by the client, and the relay
never sees anything derived from the code's words.

## Build and run

    docker build --platform linux/amd64 -t p2prelay .
    docker run -p 8080:8080 p2prelay

The server speaks plain HTTP on `RELAY_ADDR` (default `:8080`). `p2p.py`
connects over HTTPS, so put TLS in front of it (Azure App Service does this).

## Deployment notes

Pushes to `main` publish the relay image to GitHub Container Registry and can deploy it to App Service; see [docs/deployment.md](../docs/deployment.md).

- **Run exactly one instance.** Sessions and rate-limit state live in memory;
  with several instances the two peers could land on different ones.
- **Client IP** is read only from the `X-Client-IP` header (set by Azure App
  Service). `X-Forwarded-For` is ignored on purpose. Requests without a valid
  value share one "unknown" bucket with 4x the limits. If you put another proxy
  in front (Front Door, Cloudflare), update `clientIP()` in `main.go`.
  The relay logs a warning if most requests have no valid `X-Client-IP`.
- **Limits** (constants at the top of `main.go`): 2000 sessions, 512 MiB queued
  in total, 50 req/s per IP, 1 new session per 5 s per IP, 8 concurrent
  long-polls per IP. A request body may take up to 90 s to arrive, so slow
  uplinks still get their (512 KB) batches through.
- **Mailbox readers.** Reading a mailbox drains it, so each client sends a
  random reader id (`?rid=`). The first id to poll a direction owns it; any
  other reader gets `409 Conflict`. Short-code mailboxes come from a public
  6-digit number, so without this anyone could swallow the handshake meant
  for the real peer. Old clients without an id can still read a direction
  nobody has claimed.
- **Browser client** (`web/`): it calls the relay from the page's own origin,
  so the relay sends CORS headers for the origins in `RELAY_ALLOWED_ORIGINS`
  (comma-separated, default `https://share.nlpdf.site`). The CLI clients send
  no `Origin` header and are unaffected. Set it as an App Service app setting
  if the site lives elsewhere.
- **Egress budget** (`budget.go`). Azure bills the data the relay sends out,
  and a relayed transfer sends out about the whole file. Three caps, set as
  App Service app settings:

  | Setting | Default | Meaning |
  |---|---|---|
  | `RELAY_MONTHLY_MAX_GB` | `50` | Bytes the relay may send out per calendar month (UTC), all users together. 50 leaves the other half of Azure's free 100 GB for other apps in the subscription. `0` = no cap. |
  | `RELAY_IP_MAX_MB` | `512` | Bytes one client IP (an IPv6 /64) may push through the relay per month. `0` = no cap. |
  | `RELAY_SESSION_MAX_MB` | `128` | Bytes one transfer may push through the relay. `0` = no cap. |
  | `RELAY_USAGE_FILE` | *(unset)* | Where to save the month's counts so restarts don't reset them, e.g. `/home/relay-usage.json`. Needs `WEBSITES_ENABLE_APP_SERVICE_STORAGE=true`. Unset = memory only. |

  Past a cap, `/send` returns `403 relay quota reached`, except for the first
  256 KB of each session, which never count against anything. So short-code
  handshakes, and therefore direct peer-to-peer transfers (which cost
  nothing), keep working for everyone. Only relayed file data is refused.
  Because anyone can open new sessions, that allowance has a ceiling too:
  once the month's total passes the cap by a further tenth (55 GB with the
  default 50), everything is refused, handshakes included, until the next
  month. Real handshakes are a few KB, so only abuse gets that far.
  The count includes a small per-response allowance for headers, so it errs
  high; still set an Azure budget alert as a backstop.
- Health check: `GET /healthz`.
