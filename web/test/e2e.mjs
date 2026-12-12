// Browser end-to-end test: two Chromium pages send files and text to each
// other through a local relay and web server.
//
//   WEB_URL=http://127.0.0.1:9090 node web/test/e2e.mjs
//
// Needs Playwright with Chromium. PLAYWRIGHT_DIR may point at a folder whose
// node_modules holds it (CI installs it outside the repo). CHROME_PATH may
// point at an installed Chrome/Chromium instead of Playwright's download.
import { createRequire } from "node:module";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const require = createRequire(process.env.PLAYWRIGHT_DIR ? join(process.env.PLAYWRIGHT_DIR, "x.js") : import.meta.url);
const { chromium } = require("playwright");

const WEB = process.env.WEB_URL || "http://127.0.0.1:9090";
const dir = mkdtempSync(join(tmpdir(), "p2pweb-"));
const payload = join(dir, "payload.bin");
writeFileSync(payload, randomBytes(5 * 1024 * 1024));
const sha = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");
// Bigger than the relay's 120 MB file limit; sparse, so it costs no disk.
const bigFile = join(dir, "big.bin");
writeFileSync(bigFile, "");
truncateSync(bigFile, 121_000_000);

const browser = await chromium.launch({
  args: ["--disable-features=WebRtcHideLocalIpsWithMdns"],
  executablePath: process.env.CHROME_PATH || undefined,
});
const errors = [];

// opts.noServiceWorker: the in-memory download path. opts.noWebRtc: a browser
// where WebRTC can't work (a network that blocks it).
async function page(name, opts = {}) {
  const ctx = await browser.newContext({ acceptDownloads: true });
  const p = await ctx.newPage();
  p.on("pageerror", (e) => errors.push(`${name}: ${e.message}`));
  if (opts.noServiceWorker)
    await p.addInitScript(() => Object.defineProperty(Navigator.prototype, "serviceWorker", { get: () => undefined }));
  if (opts.noWebRtc) await p.addInitScript(() => {
    window.RTCPeerConnection = function () { throw new Error("WebRTC blocked for this test"); };
  });
  await p.goto(WEB);
  if (!opts.noServiceWorker) await p.evaluate(() => navigator.serviceWorker && navigator.serviceWorker.ready);
  return p;
}

function watchTransport(p) {
  const seen = [];
  p.on("console", (m) => { if (/Connected via/.test(m.text())) seen.push(m.text()); });
  return seen;
}

async function useRelay(p, id, on) {
  if ((await p.isChecked(id)) !== on) await p.click(`${id} + .track`);
}

async function startFile(snd, { relay = false, file = payload } = {}) {
  await useRelay(snd, "#send-relay", relay);
  await snd.setInputFiles("#file", file);
  await snd.waitForSelector("#code-box:not([hidden])");
  const code = await snd.textContent("#code");
  if (!/^\d{6}-[a-z]+-[a-z]+-[a-z]+$/.test(code)) throw new Error(`bad code ${code}`);
  return code;
}

async function enterCode(rcv, code, { relay = false } = {}) {
  await rcv.click("#tab-recv");
  await useRelay(rcv, "#recv-relay", relay);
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

async function transfer(label, { relay = false, recvRelay = false, noServiceWorker = false, want }) {
  const snd = await page("sender"), rcv = await page("receiver", { noServiceWorker });
  const seen = watchTransport(snd);
  const code = await startFile(snd, { relay });
  await enterCode(rcv, code, { relay: recvRelay });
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

// "Hide my IP address" is gone; both sides have "Use relay", off by default.
async function relayToggles() {
  const p = await page("receiver");
  if (/Hide my IP/i.test(await p.textContent("body"))) throw new Error("the page still says Hide my IP");
  if (await p.isChecked("#send-relay")) throw new Error("Use relay should be off by default (sender)");
  await p.click("#tab-recv");
  if (await p.isChecked("#recv-relay")) throw new Error("Use relay should be off by default (receiver)");
  console.log("ok - \"Use relay\" on both sides, off by default");
  await close(p);
}

async function relayThenReceiveAnother() {
  const { snd, rcv } = await transfer("sender uses relay, streamed download", { relay: true, want: "the relay" });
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
  const code = await startFile(snd, { relay: true });
  await enterCode(rcv, code);
  await receiveFile(rcv, "second");
  console.log("ok - \"Receive another\" / \"Send another\" stay on their tab, and a second transfer works");
  await close(snd, rcv);
}

// WebRTC can't connect and nobody turned on the relay: no silent fallback,
// both sides stop and suggest "Use relay".
async function noFallback() {
  const snd = await page("sender", { noWebRtc: true }), rcv = await page("receiver");
  const seen = watchTransport(snd);
  const code = await startFile(snd);
  await enterCode(rcv, code);
  await snd.waitForSelector("#status.bad", { timeout: 60000 });
  await rcv.waitForSelector("#status.bad", { timeout: 60000 });
  for (const [who, p] of [["sender", snd], ["receiver", rcv]]) {
    const msg = await p.textContent("#status");
    if (!/couldn't connect directly/.test(msg) || !/Use relay/.test(msg))
      throw new Error(`no fallback (${who}): unexpected message ${msg}`);
  }
  if (seen.length) throw new Error(`no fallback: a transport was used anyway: ${seen}`);
  console.log("ok - WebRTC blocked, relay off: both sides stop, nothing relayed");
  await close(snd, rcv);
}

// "Use relay" on the sender with a file over the relay's limit: refused
// before any code is shown.
async function tooBigForRelaySender() {
  const snd = await page("sender");
  await useRelay(snd, "#send-relay", true);
  await snd.setInputFiles("#file", bigFile);
  await snd.waitForSelector("#status.bad", { timeout: 10000 });
  const msg = await snd.textContent("#status");
  if (!/too big to send with “Use relay”/.test(msg)) throw new Error(`sender relay limit: unexpected message ${msg}`);
  if (!(await snd.isHidden("#code-box"))) throw new Error("sender relay limit: a code was shown anyway");
  console.log("ok - Use relay + 121 MB file: refused up front");
  await close(snd);
}

// The receiver turns on the relay, so the sender's big file would need it:
// both sides stop with an explanation before any data moves.
async function tooBigForRelayReceiver() {
  const snd = await page("sender"), rcv = await page("receiver");
  const code = await startFile(snd, { file: bigFile });
  await enterCode(rcv, code, { relay: true });
  await snd.waitForSelector("#status.bad", { timeout: 60000 });
  await rcv.waitForSelector("#status.bad", { timeout: 60000 });
  const s = await snd.textContent("#status"), r = await rcv.textContent("#status");
  if (!/receiver turned on “Use relay”/.test(s)) throw new Error(`receiver relay limit (sender): ${s}`);
  if (!/too big to go through the relay/.test(r)) throw new Error(`receiver relay limit (receiver): ${r}`);
  console.log("ok - receiver uses relay + 121 MB file: both sides stop and explain");
  await close(snd, rcv);
}

async function text({ relay }) {
  const snd = await page("sender"), rcv = await page("receiver");
  const seen = watchTransport(snd);
  const msg = "https://example.com/?q=ünïcödé&x=1\npassword: hunter2 🔑";
  await useRelay(snd, "#send-relay", relay);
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
  const want = relay ? "the relay" : "WebRTC";
  if (!seen.some((t) => t.includes(want))) throw new Error(`text: expected ${want}, saw ${seen}`);
  console.log(`ok - text mode over ${want}: text arrives without a download, identical`);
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
  await relayToggles();
  await relayThenReceiveAnother();
  const r = await transfer("receiver uses relay, in-memory download", { recvRelay: true, noServiceWorker: true, want: "the relay" });
  await close(r.snd, r.rcv);
  const w = await transfer("webrtc (default)", { want: "WebRTC" });
  await close(w.snd, w.rcv);
  await noFallback();
  await text({ relay: false });
  await text({ relay: true });
  await wrongCode();
  await tooBigForRelaySender();
  await tooBigForRelayReceiver();
  if (errors.length) throw new Error(`page errors:\n${errors.join("\n")}`);
  console.log("all browser tests passed");
} catch (e) {
  console.error("FAILED:", e.message);
  process.exitCode = 1;
} finally {
  await browser.close();
}
