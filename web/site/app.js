// Page logic: wires the UI to session.js.

import { startSend, startReceive, CancelledError, MAX_TEXT, D_WEBRTC } from "./session.js";
import { MismatchError, parseCode } from "./crypto.js";
import { registerDownloads, openDownload, streamingLikely, saveUrl } from "./download.js";

const $ = (id) => document.getElementById(id);
let active = null;         // the running session, if any
let offerResolve = null;   // pending Accept/Decline answer
let tab = "send";          // "send" | "recv"
let mode = "file";         // "file" | "text": what the sender sends
let finished = false;      // a session ended and its result is still on screen
let cancelReason = "";     // shown instead of "Cancelled." when set

// ---- formatting

function fmtBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return i === 0 ? `${n} B` : `${n.toFixed(1)} ${units[i]}`;
}

function fmtEta(sec) {
  if (!isFinite(sec) || sec <= 0) return "";
  sec = Math.round(sec);
  if (sec < 60) return `${sec}s left`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s left`;
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m left`;
}

// ---- options (sender only), remembered between visits

const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v === "1"; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, v ? "1" : "0"); } catch {} },
};

let locked = false;
function syncOptions() {
  const on = $("opt-webrtc").checked;
  $("opt-fallback").disabled = !on || locked;
  $("opt-fallback-row").classList.toggle("off", !on);
}
$("opt-webrtc").checked = store.get("p2p.webrtc", false);
$("opt-fallback").checked = store.get("p2p.fallback", true);
$("opt-webrtc").onchange = () => { store.set("p2p.webrtc", $("opt-webrtc").checked); syncOptions(); };
$("opt-fallback").onchange = () => store.set("p2p.fallback", $("opt-fallback").checked);
syncOptions();

// ---- mode (file / text) and tabs (send / receive)

function render() {
  const send = tab === "send", text = mode === "text";
  $("tab-send").setAttribute("aria-selected", String(send));
  $("tab-recv").setAttribute("aria-selected", String(!send));
  $("send-pane").hidden = !send;
  $("recv-pane").hidden = send;
  $("mode-file").setAttribute("aria-checked", String(!text));
  $("mode-text").setAttribute("aria-checked", String(text));
  $("drop").hidden = text;
  $("text-form").hidden = !text;
  $("headline").innerHTML = text ? "Send text to anyone<br>with a short code." : "Send a file to anyone<br>with a short code.";
}

function switchTo(newTab, newMode) {
  if (active) return;
  if (finished) reset();
  tab = newTab ?? tab;
  mode = newMode ?? mode;
  render();
}

$("tab-send").onclick = () => switchTo("send");
$("tab-recv").onclick = () => switchTo("recv");
$("mode-file").onclick = () => switchTo(null, "file");
$("mode-text").onclick = () => switchTo(null, "text");

function lock(on) {
  locked = on;
  for (const id of ["tab-send", "tab-recv", "mode-file", "mode-text", "opt-webrtc"]) $(id).disabled = on;
  syncOptions();
}

// Back to a fresh form on the same tab and mode: no page reload.
function reset(keepCode = false) {
  finished = false;
  cancelReason = "";
  $("send-pick").hidden = false;
  $("send-info").hidden = true;
  $("code-box").hidden = true;
  $("code").textContent = "";
  $("file").value = "";
  $("text-btn").disabled = !$("text-input").value;
  $("code-input").disabled = false;
  $("recv-btn").disabled = false;
  if (!keepCode) $("code-input").value = "";
  $("offer").hidden = true;
  $("accept").disabled = false;
  $("decline").disabled = false;
  $("text-out").hidden = true;
  $("text-received").value = "";
  $("status-box").hidden = true;
  $("status").textContent = "";
  $("status").className = "";
  hint("");
  notice("");
  $("via").hidden = true;
  $("progress").hidden = true;
  $("bar").style.width = "0";
  $("detail").textContent = "";
  $("save-again").hidden = true;
  $("cancel").hidden = true;
  $("again").hidden = true;
  lock(false);
}

// ---- status area

function status(text, kind = "") {
  $("status-box").hidden = false;
  $("status").textContent = text;
  $("status").className = kind;
}

function hint(text) {
  $("hint").hidden = !text;
  $("hint").textContent = text;
}

function notice(text) {
  $("notice").hidden = !text;
  $("notice").textContent = text;
}

// Redraw at most ~10 times a second: a redraw per 32 KB chunk costs real throughput.
let lastDraw = 0;
function progress(done, total, bps) {
  const now = performance.now();
  if (done < total && done > 0 && now - lastDraw < 100) return;
  lastDraw = now;
  $("progress").hidden = false;
  const pct = total ? Math.floor((done / total) * 100) : 100;
  $("bar").style.width = `${pct}%`;
  let d = `${fmtBytes(done)} of ${fmtBytes(total)} · ${pct}%`;
  if (bps > 0 && done < total) d += ` · ${fmtBytes(bps)}/s · ${fmtEta((total - done) / bps)}`;
  $("detail").textContent = d;
  status(done < total ? (tab === "send" ? "Sending…" : "Receiving…") : "Finishing…");
}

function connected(kind) {
  const direct = kind === D_WEBRTC;
  $("via").hidden = false;
  $("via").textContent = direct ? "Connected directly (WebRTC)" : "Connected through the relay";
  $("via").className = direct ? "via direct" : "via";
  console.info(`Connected via ${direct ? "WebRTC (direct)" : "the relay"}.`);
}

function fallback() {
  notice("WebRTC failed. Falling back to the relay.");
  console.info("WebRTC failed; falling back to the relay.");
}

function begin() {
  finished = false;
  lock(true);
  $("status-box").hidden = false;
  $("cancel").hidden = false;
  $("again").hidden = true;
  hint("");
  notice("");
  $("via").hidden = true;
  window.addEventListener("beforeunload", warnLeave);
}

function finish(text, kind, sentText) {
  status(text, kind);
  hint("");
  $("cancel").hidden = true;
  $("again").hidden = false;
  $("again").textContent = tab === "send"
    ? (sentText ? "Send more text" : "Send another file")
    : "Receive another";
  $("again").dataset.keep = kind === "bad" && tab === "recv" ? "1" : "";
  $("offer").hidden = true;
  if (kind === "bad") $("progress").hidden = true;
  active = null;
  finished = true;
  lock(false);
  window.removeEventListener("beforeunload", warnLeave);
}

function warnLeave(e) { e.preventDefault(); e.returnValue = ""; }

function explain(err) {
  if (err instanceof CancelledError) return "Cancelled.";
  if (err instanceof MismatchError)
    return "The codes didn't match. Check the code for typos; the sender needs to start again for a new code.";
  return err && err.message ? err.message : String(err);
}

async function run(ctl, sentText = false) {
  active = ctl;
  try {
    await ctl.result;
  } catch (e) {
    if (ctl.cancelled) finish(cancelReason || "Cancelled.", cancelReason ? "bad" : "", sentText);
    else finish(explain(e), "bad", sentText);
  }
}

async function cancelActive(reason = "") {
  if (!active) return;
  cancelReason = reason;
  $("cancel").disabled = true;
  if (offerResolve) { offerResolve(null); offerResolve = null; }
  await active.cancel();
  $("cancel").disabled = false;
}

$("cancel").onclick = () => cancelActive();
// Start again on the same tab and mode. After a failed receive the code stays,
// so a typo can be fixed.
$("again").onclick = () => {
  reset($("again").dataset.keep === "1");
  if (tab === "send" && mode === "text") $("text-input").focus();
  if (tab === "recv") $("code-input").focus();
};

// ---- send

function sendItem(item, label) {
  if (active) return;
  $("send-pick").hidden = true;
  $("send-info").hidden = false;
  $("send-file").textContent = label;
  begin();
  status("Preparing…");
  const isText = item.kind === "text";
  const opts = { webrtc: $("opt-webrtc").checked, fallback: $("opt-fallback").checked };
  let ctl;
  try {
    ctl = startSend(item, opts, {
      code(code) {
        $("code").textContent = code;
        $("code-box").hidden = false;
        $("copy-code").onclick = () => copy(code, $("copy-code"), "Copy code");
        $("copy-link").onclick = () => copy(`${location.origin}${location.pathname}#${code}`, $("copy-link"), "Copy link");
      },
      status: (t) => status(t),
      hint,
      fallback,
      connected(kind) { $("code-box").hidden = true; connected(kind); },
      waitingAccept: () => status(isText ? "Sending…" : "Waiting for the receiver to accept…"),
      progress: isText ? () => {} : progress,
      done: (t) => finish(t, "ok", isText),
    });
  } catch (e) {
    finish(explain(e), "bad", isText);
    return;
  }
  run(ctl, isText);
}

function pickFile(file) {
  if (!file || active || mode !== "file" || tab !== "send") return;
  if (finished) reset();
  sendItem({ kind: "file", file }, `${file.name} (${fmtBytes(file.size)})`);
}

async function copy(text, btn, label) {
  const span = btn.querySelector("span") || btn;    // keep the icon, swap the words
  try {
    await navigator.clipboard.writeText(text);
    span.textContent = "Copied";
  } catch {
    span.textContent = "Copy failed";
  }
  setTimeout(() => (span.textContent = label), 1500);
}

$("file").onchange = (e) => pickFile(e.target.files[0]);
const drop = $("drop");
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  if (e.dataTransfer.files.length) pickFile(e.dataTransfer.files[0]);
});

const textBytes = (t) => new TextEncoder().encode(t).length;
$("text-input").oninput = () => {
  const t = $("text-input").value;
  const n = textBytes(t);
  $("text-count").textContent = n > MAX_TEXT
    ? `Too long: ${fmtBytes(n)} (at most ${fmtBytes(MAX_TEXT)}). Send it as a file instead.`
    : `${t.length.toLocaleString()} character${t.length === 1 ? "" : "s"}`;
  $("text-count").classList.toggle("bad", n > MAX_TEXT);
  $("text-btn").disabled = !t || n > MAX_TEXT;
};
$("text-form").onsubmit = (e) => {
  e.preventDefault();
  const t = $("text-input").value;
  if (!t || textBytes(t) > MAX_TEXT || active) return;
  sendItem({ kind: "text", text: t }, `Text (${t.length.toLocaleString()} character${t.length === 1 ? "" : "s"})`);
};
// Ctrl/Cmd+Enter sends.
$("text-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); $("text-form").requestSubmit(); }
});

// ---- receive

$("recv-form").onsubmit = (e) => {
  e.preventDefault();
  if (active) return;
  const text = $("code-input").value;
  if (finished) reset(true);
  try {
    parseCode(text);
  } catch (err) {
    status(err.message, "bad");
    return;
  }
  $("code-input").disabled = true;
  $("recv-btn").disabled = true;
  begin();
  status("Connecting…");
  const ctl = startReceive(text, {
    status: (t) => status(t),
    hint,
    fallback,
    connected,
    offer: (meta) => offer(meta),
    text: (t) => showText(t),
    progress,
    done: (t) => finish(t, "ok"),
  });
  run(ctl);
};

function showText(t) {
  $("text-out").hidden = false;
  $("text-received").value = t;
  $("progress").hidden = true;
  $("detail").textContent = "";
  $("copy-text").onclick = () => copy(t, $("copy-text"), "Copy text");
}

function offer(meta) {
  $("offer").hidden = false;
  $("offer-name").textContent = meta.name;
  $("offer-size").textContent = fmtBytes(meta.size);
  const note = $("offer-note");
  note.hidden = streamingLikely() || meta.size < 1024 ** 3;
  note.textContent = "This browser keeps the whole file in memory until it finishes, so a file this big may fail.";
  status("The sender wants to send you this file.");
  return new Promise((resolve) => {
    offerResolve = resolve;
    $("decline").onclick = () => { offerResolve = null; $("offer").hidden = true; resolve(null); };
    $("accept").onclick = async () => {
      $("accept").disabled = $("decline").disabled = true;
      status("Starting the download…");
      const sink = await openDownload(meta, () => cancelActive("You cancelled the download."));
      if (!offerResolve) { sink.abort(); return; }      // cancelled meanwhile
      offerResolve = null;
      $("offer").hidden = true;
      resolve(wrapSink(sink, meta));
    };
  });
}

// If the file had to be collected in memory, keep a link in case the
// browser blocked the automatic download.
function wrapSink(sink, meta) {
  if (sink.streaming) return sink;
  return {
    write: (c) => sink.write(c),
    abort: () => sink.abort(),
    async close() {
      await sink.close();
      const again = Object.assign(document.createElement("a"), { href: sink.url, download: meta.name, textContent: "save it here" });
      again.onclick = (e) => { e.preventDefault(); saveUrl(sink.url, meta.name); };
      $("save-again").replaceChildren("If the download didn't start, ", again, ".");
      $("save-again").hidden = false;
    },
  };
}

// ---- start-up

render();
if (!window.isSecureContext || !crypto.subtle) {
  status("This page must be opened over HTTPS.", "bad");
  $("drop").style.pointerEvents = "none";
  $("recv-btn").disabled = true;
  $("text-btn").disabled = true;
} else {
  registerDownloads();
  if (location.hash.length > 1) {
    // Opened from a share link: fill in the code, then drop it from the address bar.
    let code = location.hash.slice(1);
    try { code = decodeURIComponent(code); } catch { /* a malformed link: use it as typed */ }
    $("code-input").value = code;
    history.replaceState(null, "", location.pathname + location.search);
    tab = "recv";
    render();
    $("recv-btn").focus();
  }
}
