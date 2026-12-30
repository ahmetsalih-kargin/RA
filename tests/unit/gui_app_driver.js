// Runs gui/static/app.js in a minimal fake browser: node gui_app_driver.js <app.js> <scenario>
// Exit status 0: the scenario's assertions hold. Started by test_gui_app.py.
"use strict";
const assert = require("assert");
const fs = require("fs");
const vm = require("vm");

class Element {
  constructor(tag) {
    Object.assign(this, { tag, childList: [], dataset: {}, style: {}, attributes: {}, listeners: {}, className: "",
                          value: "", checked: false, disabled: false, text: "" });
    const names = new Set();
    this.classList = {
      add: (...c) => c.forEach((x) => names.add(x)),
      remove: (...c) => c.forEach((x) => names.delete(x)),
      toggle: (c, on) => (on ? names.add(c) : names.delete(c)),
      contains: (c) => names.has(c),
    };
  }
  get children() { return this.childList; }
  get childElementCount() { return this.childList.length; }
  get firstElementChild() { return this.childList[0]; }
  set innerHTML(_) { this.childList = []; }
  get textContent() { return this.text + this.childList.map((c) => c.textContent).join(""); }
  set textContent(value) { this.text = String(value); this.childList = []; }
  appendChild(node) {
    for (const child of node.tag === "#fragment" ? node.childList : [node]) {
      child.parent = this;
      this.childList.push(child);
      if (this.tag === "select" && this.childList.length === 1) this.value = child.attributes.value ?? "";
    }
    return node;
  }
  remove() { this.parent.childList.splice(this.parent.childList.indexOf(this), 1); }
  setAttribute(name, value) { this.attributes[name] = value; }
  getAttribute(name) { return this.attributes[name]; }
  addEventListener(name, f) { (this.listeners[name] ||= []).push(f); }
  fire(name) {
    const event = { preventDefault() {}, target: this, currentTarget: this };
    return Promise.all((this.listeners[name] || []).map((f) => f(event)));
  }
  querySelector(q) { return this.childList.find((c) => "." + c.className === q) || null; }
  querySelectorAll() { return []; }
  scrollIntoView() {}
}

const JOB = "a".repeat(12);
const elements = {};
const requests = [];
const streams = [];
const timers = [];
const answers = {};      // "METHOD path" or path -> [status, data], or "down"
const store = { firmae_gui_lang: "en" };      // the storage of this port, shared by all tabs
let storageBlocked = false;
const window = {
  confirm: () => true,
  location: { hash: "", reload() {} },
  history: { replaceState: (_, __, address) => (window.location.hash = address.slice(1)) },
};

const byId = (id) => (elements[id] ||= new Element(/Select|Selector|Conf$|Distro$/.test(id) ? "select" : "div"));
const document = {
  documentElement: {}, body: new Element("body"), getElementById: byId,
  createElement: (tag) => new Element(tag), createDocumentFragment: () => new Element("#fragment"),
  createTextNode: (text) => Object.assign(new Element("#text"), { text }),
  querySelector: () => null,
  querySelectorAll: () => [],
};
class EventSource {
  constructor(url) { this.url = url; this.on = {}; streams.push(this); }
  addEventListener(name, f) { this.on[name] = f; }
  send(name, data) { if (!this.closed) this.on[name]({ data: JSON.stringify(data) }); }
  close() { this.closed = true; }
}
async function fetch(path, options) {
  const method = options.method || "GET";
  requests.push({ method, path, key: options.headers["X-FirmAE-Token"],
                  body: options.body && JSON.parse(options.body) });
  const answer = answers["all"] || answers[`${method} ${path}`] || answers[path] || [200, {}];
  if (answer === "down") throw new TypeError("Failed to fetch");
  return { ok: answer[0] < 300, status: answer[0], json: async () => answer[1] };
}

const settle = () => new Promise((done) => setImmediate(() => setImmediate(done)));
// Run the page's timers that are due within `ms`, and what they lead to
async function pass(ms) {
  for (const timer of timers.splice(0)) (timer.ms <= ms ? timer.f() : timers.push(timer));
  await settle();
}
const lines = (stream, from, to) => {
  for (let seq = from; seq <= to; seq++) stream.send("log", { seq, ts: "0", text: `line ${seq}` });
};
const rows = () => byId("consoleOutput").children.map((row) => row.children[1].text);
const notice = () => (byId("panelNotice").classList.contains("hidden") ? "" : byId("panelNoticeText").textContent);
const toasts = () => byId("toastStack").children.map((toast) => toast.textContent);
const last = (method, path) => requests.filter((r) => r.method === method && r.path === path).at(-1);
const running = { id: JOB, status: "running", duration_s: 1, ticket: "t-1" };
const LOGIN = [401, { error: "x", reason: "login" }];
const keys = () => [...new Set(requests.splice(0).map((r) => r.key))];
async function refresh() {
  await byId("btnRefreshAll").fire("click");
  await settle();
}

// What is there before the page is loaded; else a key from an earlier visit
const setups = {
  key_from_the_sign_in_page() { window.location.hash = "#key=new"; store.firmae_gui_key = "of-the-last-start"; },
  made_up_key_in_the_address() { window.location.hash = "#key=forged"; answers.all = LOGIN; },
  page_without_a_key() { delete store.firmae_gui_key; answers.all = LOGIN; },
  blocked_storage() { window.location.hash = "#key=new"; storageBlocked = true; },
  blocked_storage_after_a_reload() { storageBlocked = true; answers.all = LOGIN; },
};
async function openJob() {
  byId("jobSelector").value = JOB;
  await byId("jobSelector").fire("change");
  streams.at(-1).send("status", running);
  return streams.at(-1);
}
async function choose(path) {
  byId("firmwareSelect").value = path;
  await byId("firmwareSelect").fire("change");
}
async function run() {
  await byId("runForm").fire("submit");
  await settle();
  return last("POST", "/api/jobs").body;
}

const scenarios = {
  async key_from_the_sign_in_page() {
    assert.deepEqual(keys(), ["new"]);                  // in every request, also the GETs
    assert.equal(store.firmae_gui_key, "new");          // for a reload and the next tab
    assert.equal(window.location.hash, "");
    assert.equal(notice(), "");
  },

  async key_from_an_earlier_visit() {
    assert.deepEqual(keys(), ["kept"]);
    await run();
    assert.equal(last("POST", "/api/jobs").key, "kept");
  },

  async made_up_key_in_the_address() {
    // any page can open ours like this
    assert.equal(store.firmae_gui_key, "kept");
    assert.equal(window.location.hash, "");
    assert.match(notice(), /reload it/i);
  },

  async page_without_a_key() {
    assert.match(notice(), /open the link shown in the terminal/i);
    assert.deepEqual(toasts(), []);
    store.firmae_gui_key = "new";                       // signed in with the link, in another tab
    await refresh();
    assert.match(notice(), /reload it/i);
  },

  async blocked_storage() {
    assert.deepEqual(keys(), ["new"]);                  // works, as long as the page is open
    assert.equal(notice(), "");
    await run();
    assert.equal(last("POST", "/api/jobs").key, "new");
    assert.equal(store.firmae_gui_key, "kept");
  },

  async blocked_storage_after_a_reload() {
    assert.deepEqual(keys(), [""]);
    assert.match(notice(), /Terminalde yazan bağlantıyı aç/);     // the language is not known either
  },

  async brand_of_the_selected_firmware() {
    // the first one is selected without any "change" event
    assert.equal((await run()).brand, "tplink");
    await choose("loose.bin");
    assert.equal((await run()).brand, "auto");         // not the other firmware's brand
    byId("brandInput").value = "acme";
    await byId("brandInput").fire("input");
    await choose("other.bin");
    assert.equal((await run()).brand, "acme");         // what the user typed stays
    await choose("dlink/x.bin");
    assert.equal((await run()).brand, "dlink");
    await refresh();
    assert.equal(byId("firmwareSelect").value, "dlink/x.bin");
  },

  async long_log() {
    const stream = await openJob();
    lines(stream, 1, 30000);
    assert(timers.filter((t) => t.ms < 1000).length <= 1);      // one redraw for all of them
    await pass(100);
    assert.equal(rows().length, 5000);
    assert.equal(rows().at(-1), "line 30000");
    lines(stream, 30001, 30010);
    await pass(100);
    assert.deepEqual([rows().length, rows()[0], rows().at(-1)], [5000, "line 25011", "line 30010"]);
    lines(stream, 30011, 30011);
    stream.send("done", { ...running, status: "succeeded" });   // nothing is left waiting
    assert.equal(rows().at(-1), "line 30011");
    assert(stream.closed);
  },

  async reconnect_continues_the_log() {
    answers[`/api/jobs/${JOB}`] = [200, { job: running }];
    let stream = await openJob();
    assert(stream.url.endsWith("/stream?ticket=t-1&from=0"));
    lines(stream, 1, 100);
    await pass(100);
    stream.onerror({});
    await settle();
    assert(stream.closed);
    assert.equal(streams.length, 1);
    await pass(5000);
    stream = streams.at(-1);
    assert.equal(streams.length, 2);
    assert(stream.url.endsWith("/stream?ticket=t-1&from=100"));
    lines(stream, 90, 103);                             // some of them are here already
    await pass(100);
    assert.deepEqual(rows().slice(-5), ["line 99", "line 100", "line 101", "line 102", "line 103"]);
    assert.equal(rows().length, 103);
  },

  async panel_does_not_answer() {
    const stream = await openJob();
    answers.all = "down";
    stream.onerror({});
    await settle();
    assert.match(notice(), /does not answer/);
    assert.deepEqual(toasts(), []);                     // said once, not once per request
    await refresh();
    assert.equal(toasts().length, 1);                   // the refresh button's own
    delete answers.all;
    await pass(5000);
    streams.at(-1).send("status", running);
    assert.equal(notice(), "");
  },

  async panel_was_restarted() {
    const stream = await openJob();
    answers.all = LOGIN;
    stream.onerror({});
    await settle();
    assert.match(notice(), /open the link shown in the terminal/i);
    assert(!("firmae_gui_key" in store));               // the old key is of no use any more
    await pass(5000);
    assert.equal(streams.length, 1);                    // no endless attempts
    store.firmae_gui_key = "new";                       // signed in again in another tab
    await run();
    assert.match(notice(), /reload it/i);
    assert.equal(store.firmae_gui_key, "new");
    assert.deepEqual(toasts(), []);
  },

  async cookie_was_lost_for_a_while() {
    answers.all = LOGIN;
    await refresh();
    assert.match(notice(), /open the link shown in the terminal/i);
    store.firmae_gui_key = "kept";                      // the same link again: the same key
    delete answers.all;
    await refresh();
    assert.equal(notice(), "");
  },

  async job_is_unknown() {
    const stream = await openJob();
    answers[`/api/jobs/${JOB}`] = [404, { error: "Job not found" }];
    stream.onerror({});
    await settle();
    assert(toasts().some((text) => /does not know this job/.test(text)));
    await pass(5000);
    assert.equal(streams.length, 1);
  },

  async stop_button() {
    const stream = await openJob();
    const button = byId("btnStopJob");
    assert.equal(button.disabled, false);
    answers[`POST /api/jobs/${JOB}/stop`] = [400, { error: "could not be stopped" }];
    await button.fire("click");
    assert.equal(button.disabled, false);
    assert(toasts().includes("could not be stopped"));
    answers[`POST /api/jobs/${JOB}/stop`] = [200, {}];
    await button.fire("click");
    assert.equal(button.disabled, true);
    stream.send("status", { ...running, stopping: true });
    assert.deepEqual([button.disabled, button.textContent], [true, "Stopping..."]);
    assert.equal(byId("jobStatusPill").textContent, "Stopping...");
    stream.send("status", running);                     // the stop failed later on
    assert.equal(button.disabled, false);
  },

  async timeouts_of_both_branches() {
    const fields = () => [byId("cfgTimeout").value, byId("cfgCheckTimeout").value];
    assert.deepEqual([byId("cfgEtc").checked, ...fields()], [true, 360, 350]);
    byId("cfgEtc").checked = false;
    await byId("cfgEtc").fire("change");
    assert.deepEqual(fields(), [60, 50]);
    byId("cfgTimeout").value = "70";
    await byId("btnSaveConfig").fire("click");
    const { body } = last("PUT", "/api/config");
    assert.equal(body.FIRMAE_ETC, false);
    assert.deepEqual([body.TIMEOUT_ETC_TRUE, body.CHECK_TIMEOUT_ETC_TRUE], [360, 350]);
    assert.deepEqual([body.TIMEOUT_ETC_FALSE, body.CHECK_TIMEOUT_ETC_FALSE], [70, 50]);
    assert(!("TIMEOUT" in body) && !("CHECK_TIMEOUT" in body));
  },

  async name_that_is_not_unicode() {
    const option = byId("firmwareSelect").children.at(-1);
    assert.match(option.text, /^bad\\xff\.bin /);
    await choose("bad\udcff.bin");
    await byId("btnDeleteSelectedFw").fire("click");
    assert.deepEqual(last("DELETE", "/api/firmwares").body, { path: "bad\udcff.bin" });
  },
};

(async () => {
  answers["/api/firmwares"] = [200, { firmwares: [
    { path: "tplink/a.bin", size: 5, guessed_brand: "tplink" }, { path: "loose.bin", size: 5, guessed_brand: "" },
    { path: "other.bin", size: 5, guessed_brand: "" }, { path: "dlink/x.bin", size: 5, guessed_brand: "dlink" },
    { path: "bad\udcff.bin", display: "bad\\xff.bin", size: 5, guessed_brand: "" }] }];
  answers["/api/config"] = [200, { config: {
    FIRMAE_ETC: true, TIMEOUT: 360, CHECK_TIMEOUT: 350, TIMEOUT_ETC_TRUE: 360, CHECK_TIMEOUT_ETC_TRUE: 350,
    TIMEOUT_ETC_FALSE: 60, CHECK_TIMEOUT_ETC_FALSE: 50 } }];
  answers["/api/jobs"] = [200, { jobs: [running] }];
  answers["POST /api/jobs"] = [201, { job: running }];
  byId("autoScrollCheck").checked = true;
  byId("brandInput").value = process.argv[4];
  byId("panelNotice").classList.add("hidden");
  store.firmae_gui_key = "kept";
  setups[process.argv[3]]?.();
  vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), {
    document, EventSource, fetch, console, Blob, URL, navigator: {},
    window,
    get localStorage() {
      if (storageBlocked) throw new Error("SecurityError");
      return {
        getItem: (name) => store[name] ?? null,
        setItem: (name, value) => (store[name] = value),
        removeItem: (name) => delete store[name],
      };
    },
    setTimeout: (f, ms) => timers.push({ f, ms }), clearTimeout() {}, setInterval() {}, clearInterval() {},
  });
  await settle();
  await scenarios[process.argv[3]]();
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
