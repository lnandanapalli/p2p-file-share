// Browser end-to-end test: two Chromium pages send files and text to each
// other through a local relay and web server.
//
//   WEB_URL=http://127.0.0.1:9090 node web/test/e2e.mjs
//
// Needs Playwright with Chromium. PLAYWRIGHT_DIR may point at a folder whose
// node_modules holds it (CI installs it outside the repo).
import { createRequire } from "node:module";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const require = createRequire(process.env.PLAYWRIGHT_DIR ? join(process.env.PLAYWRIGHT_DIR, "x.js") : import.meta.url);
const { chromium } = require("playwright");

const WEB = process.env.WEB_URL || "http://127.0.0.1:9090";
const dir = mkdtempSync(join(tmpdir(), "p2pweb-"));
const payload = join(dir, "payload.bin");
writeFileSync(payload, randomBytes(5 * 1024 * 1024));
const sha = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");

const browser = await chromium.launch({ args: ["--disable-features=WebRtcHideLocalIpsWithMdns"] });
const errors = [];

// opts.noServiceWorker: the in-memory download path. opts.noWebRtc: a browser
// where WebRTC can't work, to make the sender's direct attempt fail.
async function page(name, opts = {}) {
  const ctx = await browser.newContext({ acceptDownloads: true });
  const p = await ctx.newPage();
  p.on("pageerror", (e) => errors.push(`${name}: ${e.message}`));
  if (opts.noServiceWorker)
    await p.addInitScript(() => Object.defineProperty(Navigator.prototype, "serviceWorker", { get: () => undefined }));
  if (opts.noWebRtc) await p.addInitScript(() => { window.RTCPeerConnection = undefined; });
  await p.goto(WEB);
  if (!opts.noServiceWorker) await p.evaluate(() => navigator.serviceWorker && navigator.serviceWorker.ready);
  return p;
}

function watchTransport(p) {
  const seen = [];
  p.on("console", (m) => { if (/Connected via|falling back/.test(m.text())) seen.push(m.text()); });
  return seen;
}

async function setOptions(p, { webrtc = false, fallback = true } = {}) {
  if ((await p.isChecked("#opt-webrtc")) !== webrtc) await p.click("#opt-webrtc + .track");
  if (webrtc && (await p.isChecked("#opt-fallback")) !== fallback) await p.click("#opt-fallback + .track");
}

async function startFile(snd, opts) {
  await setOptions(snd, opts);
  await snd.setInputFiles("#file", payload);
  await snd.waitForSelector("#code-box:not([hidden])");
  const code = await snd.textContent("#code");
  if (!/^\d{6}-[a-z]+-[a-z]+-[a-z]+$/.test(code)) throw new Error(`bad code ${code}`);
  return code;
}

async function enterCode(rcv, code) {
  await rcv.click("#tab-recv");
  await rcv.fill("#code-input", code);
  await rcv.click("#recv-btn");
}

async function receiveFile(rcv, label) {
  await rcv.waitForSelector("#offer:not([hidden])", { timeout: 60000 });
  const download = rcv.waitForEvent("download", { timeout: 120000 });
  await rcv.click("#accept");
  const got = join(dir, `got-${label}.bin`);
  await (await download).saveAs(got);
  await rcv.waitForSelector("#status.ok", { timeout: 60000 });
  if (sha(got) !== sha(payload)) throw new Error(`${label}: received file differs`);
}

async function transfer(label, { webrtc, noServiceWorker = false, want }) {
  const snd = await page("sender"), rcv = await page("receiver", { noServiceWorker });
  const seen = watchTransport(snd);
  const code = await startFile(snd, { webrtc });
  await enterCode(rcv, code);
  await receiveFile(rcv, label);
  // Streamed through the service worker, the page never holds the file, so
  // there is no "save it here" fallback link.
  if ((await rcv.isVisible("#save-again")) !== noServiceWorker)
    throw new Error(`${label}: expected the ${noServiceWorker ? "in-memory" : "streamed"} download`);
  await snd.waitForSelector("#status.ok", { timeout: 30000 });
  if (!seen.some((t) => t.includes(want))) throw new Error(`${label}: expected ${want}, saw ${seen}`);
  console.log(`ok - ${label}: 5 MB transferred, identical (${seen.join("; ")})`);
  return { snd, rcv };
}

async function close(...pages) { for (const p of pages) await p.context().close(); }

// The receiver has no transport options; the default is the relay.
async function receiverHasNoOptions() {
  const p = await page("receiver");
  await p.click("#tab-recv");
  if (await p.locator("#recv-pane input[type=checkbox]").count()) throw new Error("the receive pane has options");
  if (await p.isChecked("#opt-webrtc")) throw new Error("WebRTC should be off by default");
  if (!(await p.isDisabled("#opt-fallback"))) throw new Error("fallback should be disabled while WebRTC is off");
  console.log("ok - relay by default; WebRTC and fallback are sender-only options");
  await close(p);
}

async function relayThenReceiveAnother() {
  const { snd, rcv } = await transfer("relay (default), streamed download", { webrtc: false, want: "the relay" });
  // "Receive another" must stay on the receive tab, with a fresh form.
  await rcv.click("#again");
  if ((await rcv.getAttribute("#tab-recv", "aria-selected")) !== "true") throw new Error("Receive another left the receive tab");
  if (await rcv.inputValue("#code-input")) throw new Error("the code field wasn't cleared");
  if (await rcv.isDisabled("#code-input")) throw new Error("the code field is still disabled");
  // "Send another file" stays on the send tab, ready for a file.
  await snd.click("#again");
  if ((await snd.getAttribute("#tab-send", "aria-selected")) !== "true") throw new Error("Send another left the send tab");
  if (await snd.isHidden("#drop")) throw new Error("the file picker isn't back");
  // And the second round works without a reload.
  const code = await startFile(snd, { webrtc: false });
  await enterCode(rcv, code);
  await receiveFile(rcv, "second");
  console.log("ok - \"Receive another\" / \"Send another\" stay on their tab, and a second transfer works");
  await close(snd, rcv);
}

async function webrtcFallback() {
  const snd = await page("sender"), rcv = await page("receiver", { noWebRtc: true });
  const seen = watchTransport(snd);
  const code = await startFile(snd, { webrtc: true, fallback: true });
  await enterCode(rcv, code);
  const start = Date.now();
  await snd.waitForSelector("#notice:not([hidden])", { timeout: 20000 });
  const secs = (Date.now() - start) / 1000;
  const msg = await snd.textContent("#notice");
  if (!/WebRTC failed.*relay/i.test(msg)) throw new Error(`fallback: unexpected notice ${msg}`);
  await rcv.waitForSelector("#notice:not([hidden])", { timeout: 20000 });
  await receiveFile(rcv, "fallback");
  if (!seen.some((t) => t.includes("the relay"))) throw new Error(`fallback: expected the relay, saw ${seen}`);
  console.log(`ok - WebRTC failure falls back to the relay (notice after ${secs.toFixed(1)}s)`);
  await close(snd, rcv);
}

async function webrtcNoFallback() {
  const snd = await page("sender"), rcv = await page("receiver", { noWebRtc: true });
  const code = await startFile(snd, { webrtc: true, fallback: false });
  await enterCode(rcv, code);
  await snd.waitForSelector("#status.bad", { timeout: 30000 });
  await rcv.waitForSelector("#status.bad", { timeout: 30000 });
  if (!/WebRTC/.test(await snd.textContent("#status"))) throw new Error("no-fallback: sender message doesn't mention WebRTC");
  if (!/WebRTC/.test(await rcv.textContent("#status"))) throw new Error("no-fallback: receiver message doesn't mention WebRTC");
  console.log("ok - WebRTC failure with fallback off stops both sides");
  await close(snd, rcv);
}

async function text() {
  const snd = await page("sender"), rcv = await page("receiver");
  const msg = "https://example.com/?q=ünïcödé&x=1\npassword: hunter2 🔑";
  await snd.click("#mode-text");
  await snd.fill("#text-input", msg);
  await snd.click("#text-btn");
  await snd.waitForSelector("#code-box:not([hidden])");
  await enterCode(rcv, await snd.textContent("#code"));
  await rcv.waitForSelector("#text-out:not([hidden])", { timeout: 60000 });
  const got = await rcv.inputValue("#text-received");
  if (got !== msg) throw new Error(`text: got ${JSON.stringify(got)}`);
  await snd.waitForSelector("#status.ok", { timeout: 30000 });
  await snd.click("#again");
  if ((await snd.getAttribute("#mode-text", "aria-checked")) !== "true") throw new Error("text: Send more text left text mode");
  console.log("ok - text mode: text arrives without a download, identical");
  await close(snd, rcv);
}

async function wrongCode() {
  const snd = await page("sender"), rcv = await page("receiver");
  const [num, a, b, c] = (await startFile(snd)).split("-");
  const wrong = [num, a, b, c === "apple" ? "acid" : "apple"].join("-");   // right mailbox, wrong (valid) words
  await enterCode(rcv, wrong);
  await rcv.waitForSelector("#status.bad", { timeout: 60000 });
  await snd.waitForSelector("#status.bad", { timeout: 60000 });
  const msg = await rcv.textContent("#status");
  if (!/didn't match/.test(msg)) throw new Error(`wrong code: unexpected message ${msg}`);
  console.log("ok - wrong code: both sides stop with \"codes didn't match\"");
  await close(snd, rcv);
}

try {
  await receiverHasNoOptions();
  await relayThenReceiveAnother();
  const r = await transfer("relay, in-memory download", { webrtc: false, noServiceWorker: true, want: "the relay" });
  await close(r.snd, r.rcv);
  const w = await transfer("webrtc", { webrtc: true, want: "WebRTC" });
  await close(w.snd, w.rcv);
  await webrtcFallback();
  await webrtcNoFallback();
  await text();
  await wrongCode();
  if (errors.length) throw new Error(`page errors:\n${errors.join("\n")}`);
  console.log("all browser tests passed");
} catch (e) {
  console.error("FAILED:", e.message);
  process.exitCode = 1;
} finally {
  await browser.close();
}
