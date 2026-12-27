// A real Firefox for the browser suite, driven over WebDriver BiDi with Node's own WebSocket: no driver binary and no
// npm dependency. It runs headless with a fresh profile and home directory that are deleted afterwards, in its own
// process group, and sees neither the desktop session nor anyone's profile. One user context is one person: cookies,
// storage, locks and channels are shared by the pages of a context and by nobody else.
import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pageLibrary, type Active, type Found, type PageOp, type Target } from "./dom";

export const FIREFOX = process.env.CS_E2E_FIREFOX ?? "/usr/bin/firefox";

const START_TIMEOUT_MS = 60_000;
const COMMAND_TIMEOUT_MS = 60_000;
/** How long an element or a condition is waited for. */
const WAIT_MS = 20_000;
const POLL_MS = 50;

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** Secrets that appear in addresses: setup, recovery and link tokens. Nothing the suite records may hold one. */
export function redact(s: string): string {
  return s.replace(/(\/s\/|#\/(?:register|recover)\/)[^\s/?#"')]+/g, "$1<token>").replace(/\brt1\.[\w.-]+/g, "<token>");
}

export type Scheme = "light" | "dark";

/** Something a page did that a user or a developer would call a fault, unless the test expects it. */
export interface PageProblem {
  readonly page: string;
  readonly kind: "page-error" | "console" | "failed-request" | "http-status";
  readonly text: string;
}

type Params = Readonly<Record<string, unknown>>;
type EventHandler = (method: string, params: Params) => void;

/** One BiDi connection: commands by ID, events to a handler. */
class Bidi {
  private readonly ws: WebSocket;
  private readonly open = new Map<number, { resolve: (v: Params) => void; reject: (e: Error) => void }>();
  private next = 0;

  private constructor(ws: WebSocket, onEvent: EventHandler) {
    this.ws = ws;
    ws.addEventListener("message", (m) => {
      const d = JSON.parse(String(m.data)) as { type: string; id?: number; result?: Params; error?: string; message?: string; method?: string; params?: Params };
      if (d.type === "event" && d.method !== undefined) {
        onEvent(d.method, d.params ?? {});
        return;
      }
      const cmd = d.id === undefined ? undefined : this.open.get(d.id);
      if (d.id === undefined || !cmd) return;
      this.open.delete(d.id);
      if (d.type === "success") cmd.resolve(d.result ?? {});
      else cmd.reject(new Error(`${d.error ?? "error"}: ${redact(d.message ?? "")}`));
    });
    ws.addEventListener("close", () => {
      for (const c of this.open.values()) c.reject(new Error("the browser closed the connection"));
      this.open.clear();
    });
  }

  static connect(url: string, onEvent: EventHandler): Promise<Bidi> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      const bidi = new Bidi(ws, onEvent);
      ws.addEventListener("open", () => {
        resolve(bidi);
      });
      ws.addEventListener("error", () => {
        reject(new Error("no BiDi connection"));
      });
    });
  }

  send(method: string, params: Params = {}): Promise<Params> {
    const id = ++this.next;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.open.delete(id);
        reject(new Error(`${method}: no answer`));
      }, COMMAND_TIMEOUT_MS);
      const settle =
        <T>(f: (v: T) => void) =>
        (v: T): void => {
          clearTimeout(timer);
          f(v);
        };
      this.open.set(id, { resolve: settle(resolve), reject: settle(reject) });
      if (this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ id, method, params }));
      else this.open.get(id)?.reject(new Error("the browser is gone"));
    });
  }

  close(): void {
    this.ws.close();
  }
}

/** Nothing but the test's own requests: no updates, telemetry, blocklists or captive-portal checks. */
function preferences(proxyPort: number): string {
  const prefs: Record<string, string | number | boolean> = {
    // Everything goes through the CONNECT proxy, which knows one host only.
    "network.proxy.type": 1,
    "network.proxy.ssl": "127.0.0.1",
    "network.proxy.ssl_port": proxyPort,
    "network.proxy.http": "127.0.0.1",
    "network.proxy.http_port": proxyPort,
    "network.proxy.no_proxies_on": "",
    "network.proxy.allow_hijacking_localhost": true,
    "network.proxy.failover_direct": false,
    "network.trr.mode": 5,
    "network.captive-portal-service.enabled": false,
    "network.connectivity-service.enabled": false,
    "network.dns.disablePrefetch": true,
    "network.prefetch-next": false,
    "app.update.disabledForTesting": true,
    "app.normandy.enabled": false,
    "browser.aboutwelcome.enabled": false,
    "browser.safebrowsing.malware.enabled": false,
    "browser.safebrowsing.phishing.enabled": false,
    "browser.search.update": false,
    "browser.shell.checkDefaultBrowser": false,
    "browser.startup.homepage_override.mstone": "ignore",
    "browser.startup.page": 0,
    "browser.newtabpage.enabled": false,
    "datareporting.policy.dataSubmissionEnabled": false,
    "extensions.update.enabled": false,
    "services.settings.server": "data:,#remote-settings-dummy/v1",
    "signon.rememberSignons": false,
    "toolkit.telemetry.reportingpolicy.firstRun": false,
    "intl.accept_languages": "en-US, en",
  };
  return Object.entries(prefs)
    .map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});\n`)
    .join("");
}

export interface FirefoxOptions {
  readonly proxyPort: number;
  /** An empty directory for the profile and home; deleted by the caller. */
  readonly tmp: string;
  readonly screenshots: string;
}

export class Firefox {
  readonly problems: PageProblem[] = [];
  readonly pages: Page[] = [];
  /** The tab that was brought to the front last; unknown after a tab was opened or closed. */
  front: Page | undefined;
  private readonly child: ChildProcess;
  private readonly screenshots: string;
  private bidi: Bidi | undefined;
  private readonly killGroup: () => void;

  private constructor(child: ChildProcess, screenshots: string) {
    this.child = child;
    this.screenshots = screenshots;
    this.killGroup = () => {
      try {
        // The browser was started as the leader of its own process group, so this reaches its children and no other browser.
        if (child.pid !== undefined) process.kill(-child.pid, "SIGKILL");
      } catch {
        // Already gone.
      }
    };
    process.once("exit", this.killGroup);
  }

  static async start(o: FirefoxOptions): Promise<Firefox> {
    const [home, profile] = [join(o.tmp, "home"), join(o.tmp, "profile")];
    for (const d of [home, profile, o.screenshots]) mkdirSync(d, { recursive: true, mode: 0o700 });
    writeFileSync(join(profile, "user.js"), preferences(o.proxyPort));
    // No display, session bus or real home: nothing of the desktop is reachable, the clipboard included.
    const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: home, XDG_RUNTIME_DIR: home, LANG: "en_US.UTF-8", TZ: process.env.TZ ?? "UTC", MOZ_CRASHREPORTER_DISABLE: "1" };
    const child = spawn(FIREFOX, ["--headless", "--no-remote", "--profile", profile, "--remote-debugging-port", "0"], {
      env,
      cwd: home,
      detached: true,
      stdio: ["ignore", "ignore", "pipe"],
    });
    const self = new Firefox(child, o.screenshots);
    // For scripts/e2e.sh, should this process be killed before it can end the browser.
    if (child.pid !== undefined) writeFileSync(join(o.tmp, "firefox.pid"), String(child.pid));
    try {
      const url = await self.listening();
      const bidi = await Bidi.connect(`${url}/session`, (m, p) => {
        self.onEvent(m, p);
      });
      self.bidi = bidi;
      await bidi.send("session.new", { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
      await bidi.send("session.subscribe", { events: ["log.entryAdded", "network.fetchError", "network.responseCompleted"] });
      return self;
    } catch (e) {
      await self.stop();
      throw e;
    }
  }

  private listening(): Promise<string> {
    return new Promise((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => {
        reject(new Error(`firefox did not start:\n${out}`));
      }, START_TIMEOUT_MS);
      this.child.stderr?.setEncoding("utf8").on("data", (d: string) => {
        // Read to the end, or the browser would block on a full pipe; kept only until it listens.
        if (timer.hasRef()) out += d;
        const url = /WebDriver BiDi listening on (ws:\/\/\S+)/.exec(out)?.[1];
        if (url === undefined) return;
        clearTimeout(timer);
        timer.unref();
        out = "";
        resolve(url);
      });
      this.child.once("error", reject);
      this.child.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`firefox ended with ${String(code)}:\n${out}`));
      });
    });
  }

  send(method: string, params?: Params): Promise<Params> {
    if (!this.bidi) return Promise.reject(new Error("the browser is not running"));
    return this.bidi.send(method, params);
  }

  /** A person with their own browser storage. */
  async person(name: string): Promise<Person> {
    const { userContext } = (await this.send("browser.createUserContext")) as { userContext: string };
    return new Person(this, name, userContext);
  }

  private onEvent(method: string, p: Params): void {
    const context = (p.context ?? (p.source as Params | undefined)?.context) as string | undefined;
    const page = this.pages.find((x) => x.context === context)?.name ?? "(no page)";
    const add = (kind: PageProblem["kind"], text: string): void => {
      this.problems.push({ page, kind, text: redact(text) });
    };
    if (method === "log.entryAdded") {
      const { type, level, text } = p as { type?: string; level?: string; text?: string | null };
      if (type === "javascript") add("page-error", `${level ?? ""}: ${text ?? ""}`);
      else if (level === "error" || level === "warn") add("console", `${level}: ${text ?? ""}`);
      return;
    }
    const req = p.request as { method?: string; url?: string } | undefined;
    const where = `${req?.method ?? ""} ${URL.canParse(req?.url ?? "") ? new URL(req?.url ?? "").pathname : ""}`;
    if (method === "network.fetchError") add("failed-request", `${where}: ${String(p.errorText)}`);
    if (method === "network.responseCompleted") {
      const status = (p.response as { status?: number } | undefined)?.status ?? 0;
      if (status >= 400) add("http-status", `${where}: ${status}`);
    }
  }

  /** Writes `<name>.png`. */
  async write(page: Page, name: string, origin: "viewport" | "document" = "viewport"): Promise<void> {
    const { data } = (await this.send("browsingContext.captureScreenshot", { context: page.context, origin })) as { data: string };
    writeFileSync(join(this.screenshots, `${name}.png`), Buffer.from(data, "base64"));
  }

  /** Ends this browser, whatever state it is in. */
  async stop(): Promise<void> {
    const gone = new Promise<void>((r) => {
      if (this.child.exitCode !== null || this.child.signalCode !== null) r();
      else this.child.once("exit", () => {
        r();
      });
    });
    await this.bidi?.send("browser.close").catch(() => undefined);
    this.bidi?.close();
    await Promise.race([gone, sleep(10_000)]);
    this.killGroup();
    await Promise.race([gone, sleep(5_000)]);
    process.removeListener("exit", this.killGroup);
  }
}

export class Person {
  readonly name: string;
  readonly userContext: string;
  private readonly browser: Firefox;
  private opened = 0;

  constructor(browser: Firefox, name: string, userContext: string) {
    this.browser = browser;
    this.name = name;
    this.userContext = userContext;
  }

  /** A new tab of this person. */
  async tab(url?: string): Promise<Page> {
    const { context } = (await this.browser.send("browsingContext.create", { type: "tab", userContext: this.userContext })) as { context: string };
    this.opened++;
    const page = new Page(this.browser, context, this.opened === 1 ? this.name : `${this.name} (tab ${this.opened})`);
    this.browser.pages.push(page);
    this.browser.front = undefined;
    await page.resize(1280, 860);
    if (url !== undefined) await page.goto(url);
    return page;
  }
}

/** Key values of WebDriver (https://w3c.github.io/webdriver/#keyboard-actions). */
const KEYS: Readonly<Record<string, string>> = {
  Backspace: "\uE003",
  Tab: "\uE004",
  Enter: "\uE007",
  Shift: "\uE008",
  Control: "\uE009",
  Escape: "\uE00C",
  Space: " ",
  PageDown: "\uE00F",
  End: "\uE010",
  Home: "\uE011",
  ArrowUp: "\uE013",
  ArrowDown: "\uE015",
  Delete: "\uE017",
  F2: "\uE032",
};

export class Page {
  readonly name: string;
  readonly context: string;
  private readonly browser: Firefox;

  constructor(browser: Firefox, context: string, name: string) {
    this.browser = browser;
    this.context = context;
    this.name = name;
  }

  // ---- navigation ----

  async goto(url: string): Promise<void> {
    await this.browser.send("browsingContext.navigate", { context: this.context, url, wait: "complete" });
  }

  /** Reloads. With `wait: "none"` it returns at once, like a user who does not wait either. */
  async reload(wait: "complete" | "none" = "complete"): Promise<void> {
    await this.browser.send("browsingContext.reload", { context: this.context, wait });
  }

  async back(): Promise<void> {
    await this.browser.send("browsingContext.traverseHistory", { context: this.context, delta: -1 });
  }

  /** The address without its origin. */
  async path(): Promise<string> {
    return (await this.evaluate("location.pathname + location.hash")) as string;
  }

  async close(): Promise<void> {
    await this.browser.send("browsingContext.close", { context: this.context });
    this.browser.pages.splice(this.browser.pages.indexOf(this), 1);
    this.browser.front = undefined;
  }

  // ---- what the page shows ----

  async evaluate(expression: string): Promise<unknown> {
    return scriptValue(await this.browser.send("script.evaluate", { expression, target: { context: this.context }, awaitPromise: true }));
  }

  private async run(op: PageOp): Promise<unknown> {
    const answer = await this.browser.send("script.callFunction", {
      functionDeclaration: pageLibrary.toString(),
      arguments: [{ type: "string", value: JSON.stringify(op) }],
      target: { context: this.context },
      awaitPromise: false,
    });
    return JSON.parse(String(scriptValue(answer))) as unknown;
  }

  /** The first element `target` finds now, if any. */
  async peek(target: Target): Promise<Found | undefined> {
    return ((await this.run({ op: "find", target })) as Found | null) ?? undefined;
  }

  /** Waits until `target` is there. */
  find(target: Target, ms = WAIT_MS): Promise<Found> {
    return this.until(`${label(target)} to be there`, () => this.peek(target), ms);
  }

  /** Waits until `target` is not there. */
  async gone(target: Target, ms = WAIT_MS): Promise<void> {
    await this.until(`${label(target)} to go away`, async () => ((await this.peek(target)) === undefined ? true : undefined), ms);
  }

  async names(target: Target): Promise<string[]> {
    return (await this.run({ op: "names", target })) as string[];
  }

  async count(target: Target): Promise<number> {
    return (await this.run({ op: "count", target })) as number;
  }

  async text(target?: Target): Promise<string> {
    if (target !== undefined) await this.find(target);
    return (await this.run({ op: "text", ...(target !== undefined && { target }) })) as string;
  }

  /** Waits until the page's text contains `text`. */
  async sees(text: string, ms = WAIT_MS): Promise<void> {
    await this.until(`the text “${text}”`, async () => ((await this.text()).includes(text) ? true : undefined), ms);
  }

  async active(within?: Target): Promise<Active> {
    return (await this.run({ op: "active", ...(within !== undefined && { within }) })) as Active;
  }

  /** How many pixels the page is wider than its window. */
  async overflow(): Promise<number> {
    return (await this.run({ op: "overflow" })) as number;
  }

  /** Asks until `probe` gives something. A navigation in between is not an answer. */
  async until<T>(what: string, probe: () => Promise<T | undefined>, ms = WAIT_MS): Promise<T> {
    const end = performance.now() + ms;
    for (;;) {
      let last = "";
      try {
        const got = await probe();
        if (got !== undefined) return got;
      } catch (e) {
        last = e instanceof Error ? ` (${e.message})` : "";
      }
      if (performance.now() > end) {
        const shown = await this.text().catch(() => "(no text)");
        throw new Error(`${this.name}: waited ${ms} ms for ${what}${last}. The page shows: ${redact(shown).slice(0, 1_500)}`);
      }
      await sleep(POLL_MS);
    }
  }

  // ---- input ----

  /** The element, once the user could click it: enabled, with nothing over it, and at rest. */
  private async ready(target: Target): Promise<Found> {
    let before: Found | undefined;
    return this.until(`${label(target)} to be clickable`, async () => {
      const f = await this.peek(target);
      const still = f !== undefined && before?.x === f.x && before.y === f.y;
      before = f;
      if (f === undefined || !still) return undefined;
      if (f.disabled) throw new Error("it is disabled");
      if (f.covered !== undefined) throw new Error(`covered by ${f.covered}`);
      return f;
    });
  }

  private async pointer(target: Target, clicks: number): Promise<void> {
    const f = await this.ready(target);
    const press = [
      { type: "pointerDown", button: 0 },
      { type: "pointerUp", button: 0 },
    ];
    await this.actions([
      {
        type: "pointer",
        id: "mouse",
        parameters: { pointerType: "mouse" },
        actions: [{ type: "pointerMove", x: f.x, y: f.y }, ...Array.from({ length: clicks }, () => press).flat()],
      },
    ]);
  }

  /** Brings the tab to the front: only the active window gets keys, and a person types into nothing else. */
  private async activate(): Promise<void> {
    if (this.browser.front === this) return;
    await this.browser.send("browsingContext.activate", { context: this.context });
    this.browser.front = this;
  }

  private async actions(actions: readonly Params[]): Promise<void> {
    await this.activate();
    await this.browser.send("input.performActions", { context: this.context, actions });
  }

  click(target: Target): Promise<void> {
    return this.pointer(target, 1);
  }

  doubleClick(target: Target): Promise<void> {
    return this.pointer(target, 2);
  }

  /** Turns the wheel over `target`. */
  async wheel(target: Target, deltaY: number): Promise<void> {
    const f = await this.find(target);
    await this.actions([{ type: "wheel", id: "wheel", actions: [{ type: "scroll", x: f.x, y: f.y, deltaX: 0, deltaY }] }]);
  }

  /** Presses one key, with modifiers: `Tab`, `Shift+Tab`, `Control+a`. */
  async press(chord: string): Promise<void> {
    const keys = chord.split("+").map((k) => KEYS[k] ?? k);
    await this.actions([
      { type: "key", id: "keyboard", actions: [...keys.map((value) => ({ type: "keyDown", value })), ...keys.reverse().map((value) => ({ type: "keyUp", value }))] },
    ]);
  }

  /** Types into whatever has the focus. */
  async type(text: string): Promise<void> {
    await this.actions([{ type: "key", id: "keyboard", actions: Array.from(text).flatMap((value) => [{ type: "keyDown", value }, { type: "keyUp", value }]) }]);
  }

  /** Replaces what is in a text field, with the keyboard. */
  async fill(target: Target, text: string): Promise<void> {
    await this.click(target);
    await this.press("Control+a");
    if (text.length > 0) await this.type(text);
    else await this.press("Backspace");
    const got = await this.find(target);
    if (got.value !== text) throw new Error(`${this.name}: ${label(target)} did not take the text`);
  }

  /** Chooses an option of a select with the arrow keys. */
  async choose(target: Target, option: string): Promise<void> {
    await this.activate();
    await this.find(target);
    if (!(await this.run({ op: "focus", target }))) throw new Error(`${this.name}: ${label(target)} did not take the focus`);
    await this.press("Home");
    for (let i = 0; i < 20; i++) {
      if ((await this.find(target)).value === option) return;
      await this.press("ArrowDown");
    }
    throw new Error(`${this.name}: ${label(target)} has no option “${option}”`);
  }

  /** Gives `target` the focus, as Tab would. */
  async focus(target: Target): Promise<void> {
    await this.activate();
    await this.find(target);
    if (!(await this.run({ op: "focus", target }))) throw new Error(`${this.name}: ${label(target)} did not take the focus`);
  }

  // ---- appearance ----

  async resize(width: number, height: number): Promise<void> {
    await this.browser.send("browsingContext.setViewport", { context: this.context, viewport: { width, height } });
  }

  /** The scheme the user's system prefers. */
  async scheme(value: Scheme): Promise<void> {
    await this.browser.send("emulation.setMediaFeaturesOverride", { contexts: [this.context], features: { "prefers-color-scheme": value } });
  }

  /** Screenshots `<name>-light.png` and `<name>-dark.png`. */
  async shoot(name: string): Promise<void> {
    for (const s of ["dark", "light"] as const) {
      await this.scheme(s);
      // Colours change in a transition (200 ms at most).
      await sleep(300);
      await this.browser.write(this, `${name}-${s}`);
    }
  }
}

/** The value a script returned (`script.EvaluateResult`), or the exception it ended with. */
function scriptValue(answer: Params): unknown {
  if (answer.type === "success") return (answer.result as Params | undefined)?.value;
  throw new Error(`the script failed: ${redact(String((answer.exceptionDetails as Params | undefined)?.text))}`);
}

function label(t: Target): string {
  return `${t.role ?? "element"}${t.name === undefined ? "" : ` “${redact(t.name)}”`}${t.within ? ` in ${label(t.within)}` : ""}`;
}
