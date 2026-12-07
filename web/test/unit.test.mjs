// Unit tests for the browser client's modules, run with Node's built-in test
// runner (no npm packages):  node --test web/test/
import { test } from "node:test";
import assert from "node:assert/strict";

import * as C from "../site/crypto.js";
import { SecureStream, RtcPipe, RelayPipe } from "../site/transport.js";

const enc = new TextEncoder();

// ---- codes and SPAKE2 --------------------------------------------------------

test("makeCode gives a 6-digit number and 3 valid words", () => {
  for (let i = 0; i < 200; i++) {
    const code = C.makeCode();
    assert.match(code, /^[1-9]\d{5}-[a-z]+-[a-z]+-[a-z]+$/);
    assert.equal(C.parseCode(code).code, code);
  }
});

test("parseCode accepts spaces, any case, and share links", () => {
  const want = C.parseCode("482193-apple-cactus-jungle").code;
  assert.equal(C.parseCode("  482193 Apple CACTUS jungle ").code, want);
  assert.equal(C.parseCode("https://share.nlpdf.site/#482193-apple-cactus-jungle").code, want);
  assert.equal(C.parseCode("4821-apple-cactus-jungle").nameplate, "4821");   // old 4-digit codes
});

test("parseCode rejects malformed codes", () => {
  for (const bad of ["apple-cactus-jungle", "482193-apple-cactus", "482193-apple-cactus-notaword", "1234567-apple-cactus-jungle"])
    assert.throws(() => C.parseCode(bad), undefined, bad);
});

test("SPAKE2: same code -> same key, different code -> different key", async () => {
  const pw = enc.encode("482193-apple-cactus-jungle");
  const a = await C.Spake2.create(pw, true), b = await C.Spake2.create(pw, false);
  assert.deepEqual(await a.finish(b.msg), await b.finish(a.msg));
  const c = await C.Spake2.create(enc.encode("482193-apple-cactus-judge"), false);
  assert.notDeepEqual(await a.finish(c.msg), await c.finish(a.msg));
});

test("SPAKE2 rejects elements outside the group", async () => {
  const a = await C.Spake2.create(enc.encode("pw"), true);
  await assert.rejects(a.finish(new Uint8Array(256)));
  await assert.rejects(a.finish(new Uint8Array(10)));
});

test("AES-GCM seal/open checks the associated data", async () => {
  const k = await C.aesKey(crypto.getRandomValues(new Uint8Array(32)));
  const n = C.randomNonce();
  const ct = await C.seal(k, n, enc.encode("hi"), new Uint8Array([1]));
  assert.equal(new TextDecoder().decode(await C.open(k, n, ct, new Uint8Array([1]))), "hi");
  assert.equal(await C.open(k, n, ct, new Uint8Array([2])), null);
  assert.notDeepEqual(C.randomNonce(), C.randomNonce());
});

// ---- SecureStream ------------------------------------------------------------

// Two connected in-memory pipes; `loss` drops that fraction of packets.
function pipePair({ loss = 0, kind = "relay" } = {}) {
  const mk = () => ({ kind, onpacket: null, peer: null, backlog: 0, sent: 0,
    send(p) { this.sent++; if (Math.random() < loss) return; const peer = this.peer; setTimeout(() => peer.onpacket && peer.onpacket(p), 1); },
    close: async () => {} });
  const a = mk(), b = mk();
  a.peer = b; b.peer = a;
  return [a, b];
}

async function keys() {
  const raw = crypto.getRandomValues(new Uint8Array(32)), raw2 = crypto.getRandomValues(new Uint8Array(32));
  return [await C.aesKey(raw), await C.aesKey(raw2)];
}

test("SecureStream delivers every message once and in order, despite 20% loss", async () => {
  const [k1, k2] = await keys();
  const [pa, pb] = pipePair({ loss: 0.2 });
  const tx = new SecureStream(pa, k1, k2, { rto: 150, window: 16 });
  const rx = new SecureStream(pb, k2, k1, { rto: 150, window: 16 });
  const got = [];
  rx.onmessage = async (type, payload) => { got.push(payload[0] | (payload[1] << 8)); };
  const N = 300;
  for (let i = 0; i < N; i++) await tx.send(4, new Uint8Array([i & 255, i >> 8]));
  await tx.flush(20000);
  assert.deepEqual(got, Array.from({ length: N }, (_, i) => i));
  await tx.close(0); await rx.close(0);
});

test("SecureStream ignores forged and replayed packets", async () => {
  const [k1, k2] = await keys();
  const [pa, pb] = pipePair();
  const tx = new SecureStream(pa, k1, k2), rx = new SecureStream(pb, k2, k1);
  const got = [];
  rx.onmessage = async (_t, p) => { got.push(p[0]); };
  const seen = [];
  const origSend = pa.send.bind(pa);
  pa.send = (p) => { seen.push(p); origSend(p); };
  await tx.send(4, new Uint8Array([1]));
  await tx.flush(5000);
  pb.onpacket(seen[0]);                                // replay
  const forged = seen[0].slice(); forged[forged.length - 1] ^= 1;
  pb.onpacket(forged);                                 // tamper
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(got, [1]);
  await tx.close(0); await rx.close(0);
});

test("a failing send fails the stream instead of silently stopping it", async () => {
  const [k1, k2] = await keys();
  let failOnce = true;
  const pipe = { kind: "relay", backlog: 0, onpacket: null, close: async () => {},
    send() { if (failOnce) { failOnce = false; throw new Error("boom"); } } };
  const s = new SecureStream(pipe, k1, k2);
  let reported = null;
  s.onerror = (e) => { reported = e.message; };
  await s.send(4, new Uint8Array([1]));
  await new Promise((r) => setTimeout(r, 50));
  assert.match(reported, /boom/);
  await assert.rejects(s.send(4, new Uint8Array([2])));
  await s.close(0);
});

test("nothing is resent over WebRTC (the data channel is already reliable)", async () => {
  const [k1, k2] = await keys();
  const [pa] = pipePair({ kind: "webrtc" });
  pa.peer = { onpacket: null };                         // the peer never acks
  const s = new SecureStream(pa, k1, k2, { rto: 100 });
  await s.send(4, new Uint8Array([1]));
  await new Promise((r) => setTimeout(r, 600));
  assert.equal(pa.sent, 1);
  await s.close(0);
});

test("relay: no resend while our own queue still holds data", async () => {
  const [k1, k2] = await keys();
  const [pa] = pipePair();
  pa.peer = { onpacket: null };
  pa.backlog = 5;                                      // still uploading
  const s = new SecureStream(pa, k1, k2, { rto: 100 });
  await s.send(4, new Uint8Array([1]));
  await new Promise((r) => setTimeout(r, 600));
  assert.equal(pa.sent, 1);
  pa.backlog = 0;                                      // drained, still no ack
  await new Promise((r) => setTimeout(r, 700));
  assert.ok(pa.sent > 1, "should resend once the queue has drained");
  await s.close(0);
});

// ---- RtcPipe backpressure ------------------------------------------------------

test("RtcPipe never overfills the data channel buffer", () => {
  const listeners = {};
  const dc = { readyState: "open", bufferedAmount: 0, sent: 0,
    addEventListener(t, f) { listeners[t] = f; },
    send(p) { if (this.bufferedAmount + p.length > 16e6) throw new Error("send queue is full"); this.bufferedAmount += p.length; this.sent++; } };
  const rp = new RtcPipe({ close() {} }, dc);
  for (let i = 0; i < 400; i++) rp.send(new Uint8Array(60 * 1024));   // ~24 MB at once
  assert.ok(dc.bufferedAmount <= 4 * 1024 * 1024 + 60 * 1024);
  assert.equal(dc.sent + rp.pending.length, 400);
  const before = dc.sent;
  dc.bufferedAmount = 0;
  listeners.bufferedamountlow();
  assert.ok(dc.sent > before);
});

// ---- relay caps ---------------------------------------------------------------

test("a relay 403 (over a cap) stops the stream with an explanation", async () => {
  const [k1, k2] = await keys();
  const pipe = { kind: "relay", backlog: 0, onpacket: null, onquota: null, close: async () => {}, send() {} };
  const s = new SecureStream(pipe, k1, k2);
  let reported = null;
  s.onerror = (e) => { reported = e.message; };
  pipe.onquota();
  assert.match(reported, /relay's limit was reached/);
  assert.match(reported, /120 MB/);
  await assert.rejects(s.send(4, new Uint8Array([1])));
  await s.close(0);
});

test("RelayPipe reports a 403 from the relay, on send and on receive", async () => {
  const realFetch = globalThis.fetch, realSetTimeout = globalThis.setTimeout;
  // The pipe's long request timeouts would keep the test process alive.
  globalThis.setTimeout = (fn, ms, ...args) => {
    const t = realSetTimeout(fn, ms, ...args);
    if (ms > 1000) t.unref();
    return t;
  };
  try {
    for (const which of ["send", "recv"]) {
      globalThis.fetch = async (url, init) => {
        const isSend = init && init.method === "POST";
        if ((which === "send") === isSend) return new Response("relay quota reached", { status: 403 });
        await new Promise((r) => setTimeout(r, 50));
        return new Response(new Uint8Array([0, 0]), { status: 200 });   // empty batch
      };
      const p = new RelayPipe("http://relay.test", "t".repeat(32), "s2r", "r2s");
      let told = false;
      p.onquota = () => { told = true; };
      if (which === "send") p.send(new Uint8Array(10));
      for (let i = 0; i < 40 && !told; i++) await new Promise((r) => setTimeout(r, 25));
      await p.close(0);
      assert.ok(told, `403 on ${which} not reported`);
      assert.ok(p.quotaReached);
    }
  } finally {
    globalThis.fetch = realFetch;
    globalThis.setTimeout = realSetTimeout;
  }
});
