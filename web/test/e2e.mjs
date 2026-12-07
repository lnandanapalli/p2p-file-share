// Browser end-to-end test: two Chromium pages send a file to each other
// through a local relay and web server.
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

async function page(name, { noWebRtc = false } = {}) {
  const ctx = await browser.newContext({ acceptDownloads: true });
  const p = await ctx.newPage();
  p.on("pageerror", (e) => errors.push(`${name}: ${e.message}`));
  await p.addInitScript(() => { delete window.showSaveFilePicker; });   // in-memory download path
  if (noWebRtc) await p.addInitScript(() => {                           // simulate a network that blocks WebRTC
    window.RTCPeerConnection = function () { throw new Error("WebRTC blocked for this test"); };
  });
  await p.goto(WEB);
  return p;
}

async function transfer(mode) {
  const snd = await page("sender"), rcv = await page("receiver");
  const transport = [];
  snd.on("console", (m) => { if (/Connected via/.test(m.text())) transport.push(m.text()); });
  if (mode === "relay") await snd.check("#send-relay", { force: true });
  await snd.setInputFiles("#file", payload);
  await snd.waitForSelector("#code-box:not([hidden])");
  const code = await snd.textContent("#code");
  if (!/^\d{6}-[a-z]+-[a-z]+-[a-z]+$/.test(code)) throw new Error(`bad code ${code}`);
  await rcv.click("#tab-recv");
  await rcv.fill("#code-input", code);
  await rcv.click("#recv-btn");
  await rcv.waitForSelector("#offer:not([hidden])", { timeout: 60000 });
  const download = rcv.waitForEvent("download", { timeout: 120000 });
  await rcv.click("#accept");
  const got = join(dir, `got-${mode}.bin`);
  await (await download).saveAs(got);
  await snd.waitForSelector("#status.ok", { timeout: 30000 });
  await rcv.waitForSelector("#status.ok", { timeout: 30000 });
  if (sha(got) !== sha(payload)) throw new Error(`${mode}: received file differs`);
  const want = mode === "relay" ? "the relay" : "WebRTC";
  if (!transport.some((t) => t.includes(want))) throw new Error(`${mode}: expected ${want}, saw ${transport}`);
  console.log(`ok - ${mode}: 5 MB transferred, identical (${transport[0]})`);
  await snd.context().close(); await rcv.context().close();
}

// WebRTC can't connect and nobody asked for the relay: no silent fallback,
// both sides stop and suggest "Hide my IP address".
async function noFallback() {
  const snd = await page("sender", { noWebRtc: true }), rcv = await page("receiver");
  const transport = [];
  snd.on("console", (m) => { if (/Connected via/.test(m.text())) transport.push(m.text()); });
  await snd.setInputFiles("#file", payload);
  await snd.waitForSelector("#code-box:not([hidden])");
  const code = await snd.textContent("#code");
  await rcv.click("#tab-recv");
  await rcv.fill("#code-input", code);
  await rcv.click("#recv-btn");
  await snd.waitForSelector("#status.bad", { timeout: 60000 });
  await rcv.waitForSelector("#status.bad", { timeout: 60000 });
  for (const [who, p] of [["sender", snd], ["receiver", rcv]]) {
    const msg = await p.textContent("#status");
    if (!/couldn't connect directly/.test(msg)) throw new Error(`no fallback (${who}): unexpected message ${msg}`);
  }
  if (transport.length) throw new Error(`no fallback: a transport was used anyway: ${transport}`);
  console.log("ok - WebRTC blocked, no Hide my IP: both sides stop, nothing relayed");
  await snd.context().close(); await rcv.context().close();
}

async function wrongCode() {
  const snd = await page("sender"), rcv = await page("receiver");
  await snd.setInputFiles("#file", payload);
  await snd.waitForSelector("#code-box:not([hidden])");
  const [num, a, b, c] = (await snd.textContent("#code")).split("-");
  const wrong = [num, a, b, c === "apple" ? "acid" : "apple"].join("-");   // right mailbox, wrong (valid) words
  await rcv.click("#tab-recv");
  await rcv.fill("#code-input", wrong);
  await rcv.click("#recv-btn");
  await rcv.waitForSelector("#status.bad", { timeout: 60000 });
  await snd.waitForSelector("#status.bad", { timeout: 60000 });
  const msg = await rcv.textContent("#status");
  if (!/didn't match/.test(msg)) throw new Error(`wrong code: unexpected message ${msg}`);
  console.log("ok - wrong code: both sides stop with \"codes didn't match\"");
  await snd.context().close(); await rcv.context().close();
}

// "Hide my IP" on the sender with a file over the relay's limit: refused
// before any code is shown.
async function tooBigForRelaySender() {
  const snd = await page("sender");
  await snd.check("#send-relay", { force: true });
  await snd.setInputFiles("#file", bigFile);
  await snd.waitForSelector("#status.bad", { timeout: 10000 });
  const msg = await snd.textContent("#status");
  if (!/too big to send with “Hide my IP address”/.test(msg)) throw new Error(`sender relay limit: unexpected message ${msg}`);
  if (!(await snd.isHidden("#code-box"))) throw new Error("sender relay limit: a code was shown anyway");
  console.log("ok - Hide my IP + 121 MB file: refused up front");
  await snd.context().close();
}

// The receiver hides its IP, so the sender's big file would need the relay:
// both sides stop with an explanation before any data moves.
async function tooBigForRelayReceiver() {
  const snd = await page("sender"), rcv = await page("receiver");
  await snd.setInputFiles("#file", bigFile);
  await snd.waitForSelector("#code-box:not([hidden])");
  const code = await snd.textContent("#code");
  await rcv.click("#tab-recv");
  await rcv.check("#recv-relay", { force: true });
  await rcv.fill("#code-input", code);
  await rcv.click("#recv-btn");
  await snd.waitForSelector("#status.bad", { timeout: 60000 });
  await rcv.waitForSelector("#status.bad", { timeout: 60000 });
  const s = await snd.textContent("#status"), r = await rcv.textContent("#status");
  if (!/receiver turned on “Hide my IP address”/.test(s)) throw new Error(`receiver relay limit (sender): ${s}`);
  if (!/too big to go through the relay/.test(r)) throw new Error(`receiver relay limit (receiver): ${r}`);
  console.log("ok - receiver hides IP + 121 MB file: both sides stop and explain");
  await snd.context().close(); await rcv.context().close();
}

try {
  await transfer("relay");
  await transfer("webrtc");
  await noFallback();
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
