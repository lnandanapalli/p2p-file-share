// Service worker: turns a received file into an ordinary browser download.
//
// The page streams the decrypted file here chunk by chunk; this worker hands
// it to the browser as the response to a download URL (/__p2p-dl/<id>/<name>)
// with "Content-Disposition: attachment". The browser's own download manager
// then writes it to the Downloads folder, shows it in the download bar with
// progress, and nothing is kept in memory or asks for a save location.
//
// It touches nothing but those download URLs: every other request goes to the
// network as if this worker didn't exist.

const PREFIX = new URL("__p2p-dl/", self.registration.scope).pathname;
const HIGH_WATER = 8 * 1024 * 1024;   // bytes queued here before the page waits
const downloads = new Map();          // id -> download

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

function contentDisposition(name) {
  const ascii = name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

function tell(dl, msg) {
  if (dl.client) dl.client.postMessage({ p2pdl: dl.id, ...msg });
}

// Resolves once the stream has room again (the browser read some of it).
function room(dl) {
  if (dl.ctrl.desiredSize > 0 || dl.done) return Promise.resolve();
  return new Promise((r) => dl.waiters.push(r));
}

function wake(dl) {
  for (const w of dl.waiters.splice(0)) w();
}

self.addEventListener("message", (e) => {
  const m = e.data;
  if (!m || typeof m.p2pdl !== "string") return;
  const id = m.p2pdl;

  if (m.op === "open") {
    const dl = { id, name: m.name, size: m.size, client: e.source, waiters: [], done: false, ctrl: null, fetched: false };
    dl.stream = new ReadableStream({
      start(c) { dl.ctrl = c; },
      pull() { wake(dl); },
      cancel() {
        // The user cancelled the download in the browser.
        dl.done = true;
        wake(dl);
        downloads.delete(id);
        tell(dl, { op: "cancelled" });
      },
    }, { highWaterMark: HIGH_WATER, size: (chunk) => chunk.byteLength });
    downloads.set(id, dl);
    tell(dl, { op: "opened" });
    return;
  }

  const dl = downloads.get(id);
  if (!dl) {
    if (e.source) e.source.postMessage({ p2pdl: id, op: "cancelled" });
    return;
  }
  if (m.op === "chunk") {
    if (dl.done) return;
    dl.ctrl.enqueue(new Uint8Array(m.chunk));
    // Reply when there is room for more: that is the page's backpressure.
    // waitUntil keeps this worker alive meanwhile.
    e.waitUntil(room(dl).then(() => tell(dl, { op: "ack", seq: m.seq })));
  } else if (m.op === "close") {
    if (!dl.done) { dl.done = true; dl.ctrl.close(); }
    downloads.delete(id);
    wake(dl);
  } else if (m.op === "abort") {
    if (!dl.done) { dl.done = true; try { dl.ctrl.error(new Error("aborted")); } catch {} }
    downloads.delete(id);
    wake(dl);
  } else if (m.op === "ping") {
    // Keeps this worker alive while the transfer is paused.
  }
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(PREFIX)) return;
  const id = url.pathname.slice(PREFIX.length).split("/")[0];
  const dl = downloads.get(id);
  if (!dl || dl.fetched) {
    e.respondWith(new Response("This download link has expired.", { status: 404 }));
    return;
  }
  dl.fetched = true;
  const headers = {
    "Content-Type": "application/octet-stream",
    "Content-Disposition": contentDisposition(dl.name),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  };
  if (Number.isSafeInteger(dl.size) && dl.size >= 0) headers["Content-Length"] = String(dl.size);
  e.respondWith(new Response(dl.stream, { headers }));
  tell(dl, { op: "started" });
});
