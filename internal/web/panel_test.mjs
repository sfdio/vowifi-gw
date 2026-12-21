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

async function panel() {
  const dom = Object.fromEntries([...html.matchAll(/id="(.*?)"/g)].map(([, id]) => [id, element(id)]));
  const sockets = [], tracks = [], timers = new Map();
  let now = 0;
  const mocks = {
    async getUserMedia() {
      const track = { stop() { this.stopped = true; } };
      tracks.push(track);
      return { getTracks: () => [track] };
    },
    async fetch(path, options) {
      if (path === "/api/sims") return response([{ sim: "A" }, { sim: "B" }]);
      if (path.startsWith("/api/notifications")) return response({ items: [] });
      if (path.startsWith("/api/status")) return response({ phase: "ready", call_ready: true });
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
  });
  vm.runInContext(script, env);
  await tick();
  assert.equal(dom.sim.value, "A");
  const select = id => { dom.sim.value = id; dom.sim.onchange(); };
  const advance = ms => {
    now += ms;
    for (const [fn, interval] of timers) if (interval === 20) fn();
  };
  return { env, dom, select, mocks, sockets, tracks, advance };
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
  const { env, dom, sockets, tracks, select } = await panel();
  await env.audioStart();
  assert.match(sockets[0].url, /sim=A$/);
  select("B");
  assert.ok(tracks[0].stopped);
  assert.equal(sockets[0].readyState, 3);
  await env.audioStart();
  sockets[0].onclose();
  assert.match(sockets[1].url, /sim=B$/);
  assert.equal(sockets[1].readyState, 1);
  assert.equal(dom.sim.value, "B");
  assert.ok(!tracks[1].stopped);
});

test("late microphone permission is released even after the card changed", async () => {
  const { env, mocks, select } = await panel();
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
  const { env, advance, sockets } = await panel();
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
  const { env, advance, sockets, select } = await panel();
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
