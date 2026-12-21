// Offline regression tests for the actual embedded panel. No carrier, browser
// permissions, network access or third-party JavaScript dependencies required.
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const read = name => readFileSync(new URL("static/" + name, import.meta.url), "utf8");
const html = read("index.html");
const script = html.split("<script>")[1].split("</script>")[0];
const tick = () => new Promise(resolve => setImmediate(resolve));
const response = data => ({ ok: true, json: async () => data });

function element(id) {
  return {
    children: [], value: "", textContent: "", style: {},
    append(...children) {
      this.children.push(...children);
      if (id === "sim" && !this.value) this.value = children[0].value;
    },
    replaceChildren() {
      this.children = [];
      this.textContent = "";
      if (id === "sim") this.value = "";
    },
  };
}

const activeCall = { state: "active", call_id: "call-1" };
async function panel(call) {
  const dom = Object.fromEntries([...html.matchAll(/id="(.*?)"/g)].map(([, id]) => [id, element(id)]));
  const sockets = [], tracks = [], timers = new Map();
  const deadlines = new Map();
  let now = 0;
  const mocks = {
    status: { phase: "ready", generation: 1, audio_epoch: 7, call_ready: true, messaging_ready: true, call },
    async getUserMedia() {
      const track = { stop() { this.stopped = true; } };
      tracks.push(track);
      return { getTracks: () => [track] };
    },
    async fetch(path, options) {
      if (path === "/api/sims") return response([{ sim: "A" }, { sim: "B" }]);
      if (path.startsWith("/api/notifications")) return response({ items: [] });
      if (path.startsWith("/api/status")) return response(mocks.status);
      if (path.startsWith("/api/sms?")) return response([{ content: path }]);
      return response([]);
    },
  };
  class WebSocket {
    static OPEN = 1;
    readyState = 1;
    bufferedAmount = 0;
    sent = [];
    constructor(url) { this.url = url; sockets.push(this); }
    close() { this.readyState = 3; }
    send(data) { this.sent.push(data); }
  }
  class AudioContext {
    constructor({ sampleRate }) { this.sampleRate = sampleRate; }
    createBuffer(channels, n, rate) {
      this.buffer = { channels, n, rate, duration: n / rate, getChannelData: () => new Float32Array(n) };
      return this.buffer;
    }
    createBufferSource() { return { connect() {}, start() {} }; }
    get currentTime() { return now / 1000; }
    async resume() {}
    async close() { this.closed = true; }
    createMediaStreamSource() { return { connect() {}, disconnect() {} }; }
    createScriptProcessor(n) { return { n, connect() {}, disconnect() {} }; }
  }
  const env = vm.createContext({
    document: { getElementById: id => dom[id], createElement: () => element() },
    localStorage: { getItem() {} }, location: { protocol: "https:", host: "mock.invalid" },
    window: { addEventListener() {} }, navigator: { mediaDevices: mocks },
    fetch: (...args) => mocks.fetch(...args), WebSocket, AudioContext, AbortController,
    crypto: webcrypto, performance: { now: () => now }, confirm: () => true,
    setInterval(fn, ms) { timers.set(fn, ms); return fn; },
    clearInterval(fn) { timers.delete(fn); },
    setTimeout(fn, ms) { deadlines.set(fn, now + ms); return fn; },
    clearTimeout(fn) { deadlines.delete(fn); },
  });
  vm.runInContext(script, env);
  await tick();
  assert.equal(dom.sim.value, "A");
  const select = id => { dom.sim.value = id; dom.sim.onchange(); };
  const advance = ms => {
    now += ms;
    for (const [fn, due] of deadlines) if (due <= now) { deadlines.delete(fn); fn(); }
    for (const [fn, interval] of timers) if (interval === 20) fn();
  };
  const poll = async ms => {
    for (const [fn, interval] of timers) if (interval === ms) fn();
    await tick();
  };
  return { env, dom, select, mocks, sockets, tracks, advance, poll, deadlines };
}

test("late reads cannot overwrite B, or A after an A-B-A round trip", async () => {
  const { env, dom, select, mocks } = await panel();
  const normal = mocks.fetch;
  let finish, signal;
  // Deliberately ignore abort to cover a response already queued for rendering.
  mocks.fetch = (path, options) => new Promise(resolve => {
    signal = options.signal;
    finish = () => resolve(response([{ content: "old A" }]));
  });
  const late = vm.runInContext("refreshSMS()", env);
  mocks.fetch = normal;
  select("B");
  await tick();
  const body = () => dom.smsList.children[0].children[1].textContent;
  assert.ok(signal.aborted);
  assert.equal(body(), "/api/sms?sim=B");
  select("A");
  await tick();
  finish();
  await late;
  assert.equal(body(), "/api/sms?sim=A");
});

test("double click, per-card drafts, ambiguous retry and explicit new send", async () => {
  const { dom, mocks, select } = await panel();
  const normal = mocks.fetch, keys = [];
  let finish;
  mocks.fetch = (path, options) => {
    if (options.method !== "POST") return normal(path, options);
    assert.equal(path, "/api/sms?sim=A");
    keys.push(options.headers["Idempotency-Key"]);
    return new Promise(resolve => { finish = resolve; });
  };
  dom.smsTo.value = "123";
  dom.smsText.value = "hello";
  const first = dom.smsSend.onclick();
  await dom.smsSend.onclick();
  assert.equal(keys.length, 1);
  assert.equal(dom.smsSend.disabled, true);
  select("B");
  assert.equal(dom.smsText.value, "");
  dom.smsText.value = "B draft";
  finish({ ok: false, status: 502, json: async () => ({ error: "timeout" }) });
  await first;
  assert.equal(dom.smsText.value, "B draft");
  select("A");
  assert.equal(dom.smsText.value, "hello");
  assert.ok(dom.smsSend.disabled); // wait for the selected SIM's own readiness
  await tick();
  const retry = dom.smsSend.onclick();
  assert.ok(keys[0] && keys[1] === keys[0]);
  finish({ ok: false, status: 409, json: async () => ({ error: "pending" }) });
  await retry;
  const next = dom.smsNew.onclick();
  assert.notEqual(keys[2], keys[0]);
  finish(response({ message_id: "m1" }));
  await next;
  assert.equal(dom.smsText.value, "");
});

test("switch stops the previous mic and ignores old socket close", async () => {
  const { env, dom, sockets, tracks, select } = await panel(activeCall);
  await env.audioStart();
  assert.match(sockets[0].url, /sim=A$/);
  assert.match(sockets[0].url, /[?&]epoch=7&/);
  select("B");
  assert.ok(tracks[0].stopped);
  assert.equal(sockets[0].readyState, 3);
  await tick();
  await env.audioStart();
  sockets[0].onclose();
  assert.match(sockets[1].url, /sim=B$/);
  assert.equal(sockets[1].readyState, 1);
  assert.equal(dom.sim.value, "B");
  assert.ok(!tracks[1].stopped);
});

test("late microphone permission is released even after the card changed", async () => {
  const { env, mocks, select } = await panel(activeCall);
  let grant, stopped = false;
  mocks.getUserMedia = () => new Promise(resolve => { grant = resolve; });
  const starting = env.audioStart();
  await tick();
  select("B");
  grant({ getTracks: () => [{ stop() { stopped = true; } }] });
  await starting;
  assert.ok(stopped);
});

test("worklet: 5 x 128 samples, 4 paced frames, bounded backlog, no stale audio", async () => {
  const { env, advance, sockets } = await panel(activeCall);
  let processor;
  vm.runInNewContext(read("pcm-capture.js"), {
    AudioWorkletProcessor: class {}, currentTime: 0,
    registerProcessor(name, type) { assert.equal(name, "vowifid-pcm"); processor = new type(); },
  });
  env.AudioContext.prototype.audioWorklet = { async addModule(path) { assert.equal(path, "/pcm-capture.js"); } };
  env.AudioWorkletNode = class {
    port = { close() {} };
    connect() { processor.port = { postMessage: data => this.port.onmessage({ data }) }; }
    disconnect() {}
  };
  await env.audioStart();
  const socket = sockets[0];
  for (let i = 0; i < 5; i++) processor.process([[new Float32Array(128).fill(1)]]);
  assert.equal(socket.sent.length, 0);
  for (let i = 1; i <= 4; i++) { advance(20); assert.equal(socket.sent.length, i); }
  assert.equal(socket.sent[0].byteLength, 320);
  assert.equal(new DataView(socket.sent[0]).getInt16(0, true), 32767);
  processor.process([[new Float32Array(1600)]]);
  assert.equal(vm.runInContext("audio.queue.length", env), 5);
  advance(200);
  assert.equal(socket.sent.length, 4);
  env.audioStop();
});

test("fallback capture does not burst after socket congestion or a switch", async () => {
  const { env, advance, sockets, select } = await panel(activeCall);
  await env.audioStart();
  const node = vm.runInContext("audio.node", env);
  const socket = sockets[0];
  assert.equal(node.n, 256);
  const buf = { getChannelData: () => new Float32Array(node.n) };
  const feed = () => node.onaudioprocess({ inputBuffer: buf, outputBuffer: buf });
  feed();
  socket.bufferedAmount = 3200;
  advance(20);
  socket.bufferedAmount = 0;
  advance(20);
  assert.equal(socket.sent.length, 0);
  feed();
  advance(20);
  assert.equal(socket.sent.length, 1);
  select("B");
  feed();
  advance(20);
  assert.equal(socket.sent.length, 1);
});

test("idle never requests the mic, hangup/reject/stop release it before HTTP completes", async () => {
  const idle = await panel();
  await idle.env.audioStart();
  assert.equal(idle.tracks.length, 0);
  assert.equal(idle.sockets.length, 0);
  for (const action of ["hangup", "reject", "stop"]) {
    const { env, dom, mocks, sockets, tracks, advance } = await panel(
      action === "reject" ? { ...activeCall, state: "incoming" } : activeCall
    );
    await env.audioStart();
    let finish;
    const normal = mocks.fetch;
    mocks.fetch = (path, opt) => opt.method === "POST" ? new Promise(r => { finish = r; }) : normal(path, opt);
    const ending = dom[action].onclick();
    assert.equal(tracks[0].stopped, true, action);
    assert.equal(sockets[0].readyState, 3);
    advance(20);
    assert.equal(sockets[0].sent.length, 0);
    finish(response({}));
    await ending;
    await tick();
  }
});

test("a remote end, replacement call or SIM restart cannot inherit an audio stream", async () => {
  for (const change of [
    { call: { ...activeCall, state: "ended" } },
    { call: { ...activeCall, state: "failed" } },
    { call: null },
    { call: { ...activeCall, call_id: "call-2" } },
    { generation: 2 },
    { audio_epoch: 8 },
  ]) {
    const { env, mocks, tracks, sockets, poll, advance } = await panel(activeCall);
    await env.audioStart();
    const old = vm.runInContext("audio.node", env);
    const buf = { getChannelData: () => new Float32Array(256).fill(0.125) };
    old.onaudioprocess({ inputBuffer: buf, outputBuffer: buf });
    Object.assign(mocks.status, change);
    await poll(1000);
    assert.equal(tracks[0].stopped, true);
    assert.equal(sockets[0].readyState, 3);
    old.onaudioprocess({ inputBuffer: buf, outputBuffer: buf });
    advance(20);
    assert.equal(sockets[0].sent.length, 0);
  }
});

test("microphone permission arriving after a remote hangup is released", async () => {
  const { env, mocks, sockets, poll } = await panel(activeCall);
  let grant, stopped = false;
  mocks.getUserMedia = () => new Promise(r => { grant = r; });
  const starting = env.audioStart();
  await tick();
  mocks.status.call = { state: "ended", call_id: activeCall.call_id };
  await poll(1000);
  grant({ getTracks: () => [{ stop() { stopped = true; } }] });
  await starting;
  assert.ok(stopped);
  assert.equal(sockets[0].readyState, 3);
});

test("stuck status and SMS reads expire independently, late bodies cannot overwrite a recovery", async () => {
  const { env, mocks, dom, poll, advance, deadlines, tracks } = await panel(activeCall);
  await env.audioStart();
  const normal = mocks.fetch, waiting = [];
  mocks.fetch = (path, opt) => {
    if (!/^\/api\/(status|sms)\?/.test(path)) return normal(path, opt);
    return Promise.resolve({ ok: true, json: () => new Promise(resolve => {
      waiting.push({ path, signal: opt.signal, resolve });
    }) });
  };
  for (let i = 0; i < 3; i++) { await poll(1000); await poll(5000); }
  assert.equal(waiting.length, 2);
  advance(8000);
  assert.ok(waiting.every(w => w.signal.aborted));
  assert.match(dom.readMsg.textContent, /状态.*超时.*短信.*超时/);
  assert.ok(tracks[0].stopped);
  assert.ok(dom.smsSend.disabled);
  mocks.fetch = normal;
  env.showError("command error");
  await poll(1000);
  assert.doesNotMatch(dom.readMsg.textContent, /状态/);
  assert.match(dom.readMsg.textContent, /短信/);
  await poll(5000);
  assert.equal(dom.readMsg.style.display, "none");
  assert.equal(dom.msg.textContent, "command error");
  assert.equal(dom.smsSend.disabled, false);
  for (const w of waiting) w.resolve(w.path.includes("sms") ? [{ content: "late" }] : { phase: "late" });
  await tick();
  assert.equal(dom.phase.textContent, "phase: ready");
  assert.equal(dom.smsList.children[0].children[1].textContent, "/api/sms?sim=A");
  assert.equal(deadlines.size, 0);
});

test("new notification snapshot wins even if an older response ignores abort", async () => {
  const { env, mocks, dom, poll } = await panel();
  const old = [], normal = mocks.fetch;
  mocks.fetch = (path, opt) => !path.startsWith("/api/notifications") ? normal(path, opt) :
    new Promise(resolve => old.push({ signal: opt.signal, resolve }));
  const first = env.refreshNotifications();
  await poll(5000);
  assert.equal(old.length, 2);
  mocks.fetch = normal;
  await env.refreshNotifications();
  for (const r of old) {
    assert.ok(r.signal.aborted);
    r.resolve(response({ stats: { failed: 1 }, items: [{ status: "failed" }] }));
  }
  await first;
  assert.match(dom.notifyStats.textContent, /失败 0/);
  assert.equal(dom.notifyRetryAll.disabled, true);
  assert.equal(dom.notifyList.children.length, 0);
});

test("new call ID refreshes the same final state, periodic history catches a delayed commit", async () => {
  const { mocks, dom, poll } = await panel({ state: "ended", call_id: "one" });
  const normal = mocks.fetch;
  let row = "second", count = 0;
  mocks.fetch = (path, opt) => {
    if (!path.startsWith("/api/calls")) return normal(path, opt);
    count++;
    return response([{ direction: "incoming", state: "ended", peer: row }]);
  };
  mocks.status.call = { state: "ended", call_id: "two" };
  await poll(1000);
  await poll(1000);
  assert.equal(count, 1);
  assert.equal(dom.callList.children[0].children[2].textContent, "second");
  row = "third";
  await poll(15000);
  assert.equal(dom.callList.children[0].children[2].textContent, "third");
});

test("unready IMS prevents new sends and a known pre-submit failure keeps the original key", async () => {
  const { mocks, dom, poll } = await panel();
  const keys = [], normal = mocks.fetch;
  mocks.fetch = (path, opt) => {
    if (opt.method !== "POST") return normal(path, opt);
    keys.push(opt.headers["Idempotency-Key"]);
    if (keys.length === 1) return { ok: false, status: 502,
      json: async () => ({ error: "IMS is not ready", submitted: false, retryable: true }) };
    return response({ message_id: "m1" });
  };
  dom.smsTo.value = "123"; dom.smsText.value = "hello";
  mocks.status.messaging_ready = false;
  await poll(1000);
  assert.ok(dom.smsSend.disabled);
  await dom.smsSend.onclick();
  assert.equal(keys.length, 0);
  mocks.status.messaging_ready = true;
  await poll(1000);
  await dom.smsSend.onclick();
  assert.match(dom.smsResult.textContent, /未发出/);
  assert.ok(dom.smsNew.hidden);
  assert.equal(dom.smsText.value, "hello");
  await dom.smsSend.onclick();
  assert.equal(keys.length, 2);
  assert.equal(keys[0], keys[1]);
  assert.match(dom.smsResult.textContent, /已提交/);
});

test("an unrelated successful SMS does not forget an earlier ambiguous key", async () => {
  const { mocks, dom } = await panel();
  const keys = [], normal = mocks.fetch;
  mocks.fetch = (path, opt) => {
    if (opt.method !== "POST") return normal(path, opt);
    keys.push(opt.headers["Idempotency-Key"]);
    if (keys.length === 1) throw new Error("lost reply");
    return response({ message_id: "m" });
  };
  dom.smsTo.value = "123";
  for (const text of ["first", "different", "first"]) {
    dom.smsText.value = text;
    dom.smsText.oninput();
    await dom.smsSend.onclick();
  }
  assert.notEqual(keys[1], keys[0]);
  assert.equal(keys[2], keys[0]);
});

test("a wideband socket keeps 20 ms mic and playback frames across re-INVITE", async () => {
  const { env, sockets, mocks, advance } = await panel(activeCall);
  mocks.status.amr_wb_enabled = true;
  env.renderStatus(mocks.status);
  await env.audioStart();
  const socket = sockets[0];
  assert.match(socket.url, /[?&]rate=16000&/);
  const state = vm.runInContext("audio", env);
  assert.equal(state.ctx.sampleRate, 16000);
  for (const codec of ["PCMA", "AMR-WB", "AMR"]) {
    env.renderStatus({ ...mocks.status, call: { ...activeCall, codec } });
    const n = socket.sent.length;
    env.capture(state, new Float32Array(160), state.ctx.currentTime);
    advance(20);
    assert.equal(socket.sent.length, n);
    env.capture(state, new Float32Array(160).fill(1), state.ctx.currentTime);
    advance(20);
    assert.equal(socket.sent.length, n + 1);
    const data = socket.sent.at(-1);
    assert.equal(data.byteLength, 640);
    assert.equal(new DataView(data).getInt16(638, true), 32767);
    socket.onmessage({ data });
    assert.equal(state.ctx.buffer.rate, 16000);
    assert.equal(state.ctx.buffer.duration, 0.02);
    assert.equal(socket.readyState, 1);
  }
  env.audioStop();
});
