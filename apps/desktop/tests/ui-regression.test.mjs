import assert from "node:assert/strict";
import fs from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const directory = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(directory, "..", "src", "main.ts");
const source = fs.readFileSync(sourcePath, "utf8");
const settingsSource = fs.readFileSync(path.join(directory, "..", "src", "settings.ts"), "utf8");

function matchingFunction(sourceText, signature) {
  const start = sourceText.indexOf(signature);
  assert.notEqual(start, -1, `missing ${signature}`);
  const open = sourceText.indexOf("{", start);
  let depth = 0;
  let quote = null;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = open; index < sourceText.length; index += 1) {
    const character = sourceText[index];
    const next = sourceText[index + 1];
    if (lineComment) {
      if (character === "\n") lineComment = false;
      continue;
    }
    if (blockComment) {
      if (character === "*" && next === "/") {
        blockComment = false;
        index += 1;
      }
      continue;
    }
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (character === "\\") {
        escaped = true;
      } else if (character === quote) {
        quote = null;
      }
      continue;
    }
    if (character === "/" && next === "/") {
      lineComment = true;
      index += 1;
      continue;
    }
    if (character === "/" && next === "*") {
      blockComment = true;
      index += 1;
      continue;
    }
    if (character === "'" || character === '"' || character === "`") {
      quote = character;
    } else if (character === "{") {
      depth += 1;
    } else if (character === "}" && --depth === 0) {
      return sourceText.slice(start, index + 1);
    }
  }
  throw new Error(`unterminated ${signature}`);
}

function renderHarness() {
  class FakeInput {
    constructor() {
      this.id = "app-search";
      this.selectionStart = 0;
      this.selectionEnd = 0;
      this.focusCount = 0;
    }

    focus() {
      document.activeElement = this;
      this.focusCount += 1;
    }

    setSelectionRange(start, end) {
      this.selectionStart = start;
      this.selectionEnd = end;
    }
  }

  class FakeRoot {
    constructor() {
      this.assignments = 0;
      this.currentInput = new FakeInput();
      this._innerHTML = "";
    }

    set innerHTML(value) {
      this._innerHTML = value;
      this.assignments += 1;
      this.currentInput = new FakeInput();
    }

    get innerHTML() {
      return this._innerHTML;
    }

    querySelector(selector) {
      return selector === "#app-search" ? this.currentInput : null;
    }
  }

  const root = new FakeRoot();
  const document = { activeElement: null };
  function HTMLInputElement() {}
  Object.defineProperty(HTMLInputElement, Symbol.hasInstance, {
    value: (value) => value?.id === "app-search",
  });
  const context = {
    document,
    HTMLInputElement,
    root,
    lastRenderedMarkup: null,
    searchComposing: false,
    renderMarkup: () => "<initial />",
  };
  const renderSource = matchingFunction(source, "function render(): void")
    .replace("function render(): void", "function render()")
    .replace(/querySelector<[^>]+>/g, "querySelector");
  vm.runInNewContext(`${renderSource}; globalThis.render = render;`, context);
  return { context, document, root, FakeInput };
}

function pollHarness() {
  const pending = [];
  const context = {
    polling: false,
    busy: false,
    transientError: "",
    calls: 0,
    refreshes: 0,
    renders: 0,
    activeJobs: () => [{ id: "job-1", status: "running" }],
    api: (operation) => {
      assert.equal(operation, "jobs.poll");
      context.calls += 1;
      return new Promise((resolve, reject) => pending.push({ resolve, reject }));
    },
    refreshData: async () => {
      context.refreshes += 1;
    },
    render: () => {
      context.renders += 1;
    },
  };
  const pollSource = matchingFunction(
    source,
    "async function pollActiveJobs(): Promise<void>",
  )
    .replace(
      "async function pollActiveJobs(): Promise<void>",
      "async function pollActiveJobs()",
    );
  vm.runInNewContext(`${pollSource}; globalThis.pollActiveJobs = pollActiveJobs;`, context);
  return { context, pending };
}

function settingsHarness() {
  const listeners = new Map();
  const navigation = { innerHTML: "" };
  const root = {
    innerHTML: "",
    querySelector: () => navigation,
    addEventListener: (name, listener) => listeners.set(name, listener),
  };
  const sourceText = settingsSource.replace(/^import .*;\n/gm, "").replace("\nvoid start();", "");
  const context = vm.createContext({ document: { querySelector: () => root }, getCurrentWindow: () => ({}) });
  vm.runInContext(stripTypeScriptTypes(sourceText), context);
  return { context, listeners, navigation, root };
}

test("typing in settings search updates the navigation without replacing the input", () => {
  const { context, listeners, navigation, root } = settingsHarness();
  vm.runInContext("render()", context);
  const initialMarkup = root.innerHTML;
  listeners.get("input")({
    target: { id: "settings-search-input", value: "诊断", closest: () => true },
  });
  assert.equal(root.innerHTML, initialMarkup);
  assert.match(navigation.innerHTML, /data-pane="diagnostics"/);
  assert.doesNotMatch(navigation.innerHTML, /data-pane="general"/);
});

test("settings renders all valid concurrency values and selects the saved one", () => {
  const { context } = settingsHarness();
  const markup = vm.runInContext("settings = { maximumParallelJobs: 3 }; automationPane()", context);
  assert.equal([...markup.matchAll(/<option value="\d+"/g)].length, 16);
  assert.match(markup, /<option value="3" selected>3<\/option>/);
});

test("render skips unchanged markup and restores search focus and selection", () => {
  const harness = renderHarness();
  harness.context.render();
  assert.equal(harness.root.assignments, 1);
  harness.context.render();
  assert.equal(harness.root.assignments, 1);

  const activeInput = new harness.FakeInput();
  activeInput.selectionStart = 2;
  activeInput.selectionEnd = 5;
  harness.document.activeElement = activeInput;
  harness.context.renderMarkup = () => "<changed />";
  harness.context.render();

  assert.equal(harness.root.assignments, 2);
  assert.equal(harness.document.activeElement, harness.root.currentInput);
  assert.equal(harness.root.currentInput.focusCount, 1);
  assert.equal(harness.root.currentInput.selectionStart, 2);
  assert.equal(harness.root.currentInput.selectionEnd, 5);
});

test("pollActiveJobs is single-flight and releases its guard on success and failure", async () => {
  const harness = pollHarness();
  const first = harness.context.pollActiveJobs();
  assert.equal(harness.context.calls, 1);

  const concurrent = harness.context.pollActiveJobs();
  await concurrent;
  assert.equal(harness.context.calls, 1);

  harness.pending.shift().resolve();
  await first;
  assert.equal(harness.context.polling, false);
  assert.equal(harness.context.refreshes, 1);
  assert.equal(harness.context.renders, 1);

  const second = harness.context.pollActiveJobs();
  assert.equal(harness.context.calls, 2);
  harness.pending.shift().resolve();
  await second;
  assert.equal(harness.context.polling, false);

  const failed = harness.context.pollActiveJobs();
  assert.equal(harness.context.calls, 3);
  harness.pending.shift().reject(new Error("poll failed"));
  await failed;
  assert.equal(harness.context.polling, false);
  assert.equal(harness.context.transientError, "Error: poll failed");

  const afterFailure = harness.context.pollActiveJobs();
  assert.equal(harness.context.calls, 4);
  harness.pending.shift().resolve();
  await afterFailure;
  assert.equal(harness.context.polling, false);
});

test("refresh rejection waits for sibling IPC requests", async () => {
  const pending = new Map();
  const context = {
    runtime: { runtimeReady: true },
    api: (operation) => new Promise((resolve, reject) => pending.set(operation, { resolve, reject })),
  };
  const refreshSource = matchingFunction(source, "async function refreshData(): Promise<void>")
    .replace("async function refreshData(): Promise<void>", "async function refreshData()")
    .replace(/api<[^>]+>/g, "api")
    .replace(/\] as const(?=;)/g, "]");
  const refreshData = vm.runInNewContext(`${refreshSource}; refreshData`, context);
  const failure = new Error("one request failed");
  let finished = false;
  const refresh = refreshData().catch((error) => {
    finished = true;
    return error;
  });
  pending.get("applications.list").reject(failure);
  await new Promise((resolve) => setImmediate(resolve));
  const finishedWhileAnotherRequestWasPending = finished;
  for (const operation of ["bottles.list", "jobs.list", "settings.get"]) pending.get(operation).resolve([]);

  assert.equal(await refresh, failure);
  assert.equal(finishedWhileAnotherRequestWasPending, false);
});

test("render defers replacing the search input until IME composition finishes", () => {
  const { context, root } = renderHarness();
  context.render();
  const composingInput = root.currentInput;
  context.searchComposing = true;
  context.renderMarkup = () => "<polled job changed />";
  context.render();
  assert.equal(root.assignments, 1);
  assert.equal(root.currentInput, composingInput);
  context.searchComposing = false;
  context.render();
  assert.equal(root.assignments, 2);
});
