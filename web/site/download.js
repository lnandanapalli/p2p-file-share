// Saving a received file as a normal browser download.
//
// Preferred: stream it through the service worker (sw.js) to a download URL.
// The browser's download manager saves it to the Downloads folder as it
// arrives and shows it in the download bar, with progress; no save dialog,
// no size limit from memory.
//
// Fallback (no service worker, e.g. a private window in some browsers, or
// Safari): collect the file in the page and hand it to the browser as a Blob
// download when it is complete. Still an ordinary download, but held in
// memory until then.

import { sleep, setTimer, clearTimer, every } from "./timers.js";

const SW_URL = "sw.js";
const IN_FLIGHT = 8;              // chunks sent to the worker before waiting for an ack
let registration = null;

// Safari's service workers don't reliably turn a streamed response into a download.
const isSafari = /^((?!chrome|chromium|crios|fxios|android|edg).)*safari/i.test(navigator.userAgent);

export function registerDownloads() {
  if (!("serviceWorker" in navigator) || !navigator.serviceWorker || isSafari) return;
  navigator.serviceWorker.register(SW_URL, { scope: "./" })
    .then((r) => { registration = r; })
    .catch((e) => console.warn("Service worker unavailable; downloads will be collected in memory.", e));
}

export const streamingLikely = () => !!(registration || (!isSafari && navigator.serviceWorker));

async function activeWorker(ms) {
  if (!navigator.serviceWorker || isSafari) return null;
  const ready = navigator.serviceWorker.ready.then((r) => r.active);
  return Promise.race([ready, sleep(ms).then(() => null)]);
}

const randomId = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("");

// Returns a sink { write(Uint8Array), close(), abort(), streaming }.
// onCancel() runs if the user cancels the download in the browser.
export async function openDownload(meta, onCancel) {
  try {
    const s = await streamSink(meta, onCancel);
    if (s) return s;
  } catch (e) {
    console.warn("Streaming download failed; falling back to memory.", e);
  }
  return memorySink(meta);
}

async function streamSink(meta, onCancel) {
  const worker = await activeWorker(4000);
  if (!worker) return null;
  const id = randomId();
  const sw = navigator.serviceWorker;
  const acks = new Map();         // seq -> resolve
  const events = { opened: null, started: null };
  let cancelled = false, finished = false, seq = 0;

  const onMessage = (e) => {
    const m = e.data;
    if (!m || m.p2pdl !== id) return;
    if (m.op === "ack") { const r = acks.get(m.seq); acks.delete(m.seq); if (r) r(); }
    else if (m.op === "opened" && events.opened) events.opened();
    else if (m.op === "started" && events.started) events.started();
    else if (m.op === "cancelled") {
      if (finished) return;
      cancelled = true;
      for (const r of acks.values()) r();
      acks.clear();
      if (onCancel) onCancel();
    }
  };
  sw.addEventListener("message", onMessage);
  const post = (msg, transfer) => worker.postMessage({ p2pdl: id, ...msg }, transfer || []);
  const waitFor = (name, ms) => new Promise((resolve) => {
    const t = setTimer(() => { events[name] = null; resolve(false); }, ms);
    events[name] = () => { clearTimer(t); events[name] = null; resolve(true); };
  });

  const opened = waitFor("opened", 3000);
  post({ op: "open", name: meta.name, size: meta.size });
  if (!(await opened)) { sw.removeEventListener("message", onMessage); return null; }

  // Start the download: a hidden frame navigates to the URL the worker answers.
  const started = waitFor("started", 4000);
  const frame = document.createElement("iframe");
  frame.hidden = true;
  frame.src = new URL(`__p2p-dl/${id}/${encodeURIComponent(meta.name)}`, document.baseURI).href;
  document.body.appendChild(frame);
  if (!(await started)) {
    post({ op: "abort" });
    frame.remove();
    sw.removeEventListener("message", onMessage);
    return null;
  }
  // Keep the worker awake through pauses (browsers stop idle workers after ~30 s).
  const stopPing = every(() => post({ op: "ping" }), 10000);
  const cleanup = () => {
    sw.removeEventListener("message", onMessage);
    stopPing();
    setTimer(() => frame.remove(), 60000);     // removing it at once can cancel the download
  };

  const pending = [];
  return {
    streaming: true,
    async write(chunk) {
      if (cancelled) throw new Error("The download was cancelled in the browser.");
      // Copy: the chunk is a view into a bigger buffer that must not be transferred.
      const buf = chunk.slice().buffer;
      const n = seq++;
      pending.push(new Promise((r) => acks.set(n, r)));
      post({ op: "chunk", seq: n, chunk: buf }, [buf]);
      while (pending.length >= IN_FLIGHT) await pending.shift();
      if (cancelled) throw new Error("The download was cancelled in the browser.");
    },
    async close() {
      await Promise.all(pending.splice(0));
      finished = true;
      post({ op: "close" });
      cleanup();
    },
    abort() {
      finished = true;
      post({ op: "abort" });
      cleanup();
    },
  };
}

// The whole file in the page, merged into Blobs every few MB: the browser can
// keep Blob data outside the JavaScript heap, and thousands of small arrays
// make garbage collection crawl.
function memorySink(meta) {
  const blobs = [];
  let parts = [], partBytes = 0;
  const merge = () => {
    if (parts.length) blobs.push(new Blob(parts));
    parts = [];
    partBytes = 0;
  };
  return {
    streaming: false,
    url: null,
    write(chunk) {
      parts.push(chunk);
      if ((partBytes += chunk.length) >= 8 * 1024 * 1024) merge();
    },
    close() {
      merge();
      const blob = new Blob(blobs, { type: "application/octet-stream" });
      blobs.length = 0;
      this.url = URL.createObjectURL(blob);
      saveUrl(this.url, meta.name);
    },
    abort() { parts = []; blobs.length = 0; },
  };
}

export function saveUrl(url, name) {
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.hidden = true;
  document.body.appendChild(a);
  a.click();
  a.remove();
}
