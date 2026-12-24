// What runs inside the page: finding elements as a person or a screen reader does, by role and name, through open
// shadow roots. `pageLibrary` is sent to the browser as source text, so it must not use anything outside itself.

/** What to look for. Without `exact`, names match when they contain the text, ignoring case. */
export interface Target {
  readonly role?: string;
  readonly name?: string;
  readonly exact?: boolean;
  /** Only inside the element this finds. */
  readonly within?: Target;
}

/** What is known about a found element. */
export interface Found {
  readonly role: string;
  readonly name: string;
  readonly text: string;
  readonly value: string;
  readonly checked: boolean;
  readonly disabled: boolean;
  /** Its `aria-*` attributes. */
  readonly aria: Readonly<Record<string, string>>;
  /** Centre of the element in the viewport, after scrolling it into view. */
  readonly x: number;
  readonly y: number;
  /** What lies over that point, when it is neither the element nor something in it. */
  readonly covered: string | undefined;
}

export type PageOp =
  | { readonly op: "find"; readonly target: Target }
  | { readonly op: "names"; readonly target: Target }
  | { readonly op: "focus"; readonly target: Target }
  | { readonly op: "active"; readonly within?: Target }
  | { readonly op: "text"; readonly target?: Target }
  | { readonly op: "count"; readonly target: Target }
  | { readonly op: "overflow" };

/** The focused element. `inside` tells whether it is in the target that was asked for. */
export interface Active {
  readonly role: string;
  readonly name: string;
  readonly inside: boolean;
}

export function pageLibrary(json: string): string {
  const INPUT_ROLES: Record<string, string> = { checkbox: "checkbox", radio: "radio", button: "button", submit: "button", date: "date", search: "searchbox" };
  const TAG_ROLES: Record<string, string> = {
    button: "button",
    select: "combobox",
    textarea: "textbox",
    h1: "heading",
    h2: "heading",
    h3: "heading",
    li: "listitem",
    ul: "list",
    ol: "list",
    nav: "navigation",
    main: "main",
    header: "banner",
    table: "table",
    tr: "row",
    td: "cell",
    progress: "progressbar",
    option: "option",
    fieldset: "group",
  };
  const clean = (s: string): string => s.replace(/\s+/g, " ").trim();

  const roleOf = (el: Element): string => {
    const own = el.getAttribute("role");
    if (own !== null) return own;
    const tag = el.localName;
    if (tag === "input") return INPUT_ROLES[(el as HTMLInputElement).type] ?? "textbox";
    if (tag === "a") return el.hasAttribute("href") ? "link" : "";
    if (tag === "th") return el.getAttribute("scope") === "row" ? "rowheader" : "columnheader";
    return TAG_ROLES[tag] ?? "";
  };

  /** Children as they are rendered: shadow trees in place of their hosts' children, slotted nodes in their slots. */
  const flat = (n: Element): Node[] => {
    if (n instanceof HTMLSlotElement) {
      const assigned = n.assignedNodes({ flatten: true });
      return assigned.length > 0 ? assigned : [...n.childNodes];
    }
    return [...(n.shadowRoot ?? n).childNodes];
  };
  const shown = (el: Element): boolean => el instanceof HTMLSlotElement || getComputedStyle(el).display === "contents" || el.checkVisibility({ visibilityProperty: true });

  const textOf = (n: Node, accessible: boolean): string => {
    if (n.nodeType === Node.TEXT_NODE) return n.textContent ?? "";
    if (!(n instanceof Element) || !shown(n) || n.localName === "style" || n.localName === "script") return "";
    if (accessible && n.getAttribute("aria-hidden") === "true") return "";
    const inner = flat(n)
      .map((c) => textOf(c, accessible))
      .join("");
    return n instanceof HTMLElement && getComputedStyle(n).display.startsWith("inline") ? inner : ` ${inner} `;
  };

  const byId = (el: Element, ids: string): string =>
    ids
      .split(/\s+/)
      .map((id) => {
        const ref = (el.getRootNode() as Document | ShadowRoot).getElementById(id);
        return ref ? textOf(ref, true) : "";
      })
      .join(" ");

  const nameOf = (el: Element): string => {
    const by = el.getAttribute("aria-labelledby");
    if (by !== null) return clean(byId(el, by));
    const label = el.getAttribute("aria-label");
    if (label !== null) return clean(label);
    const labels = (el as Partial<HTMLInputElement>).labels;
    if (labels && labels.length > 0) return clean([...labels].map((l) => textOf(l, true)).join(" "));
    if (el.localName === "fieldset") {
      const legend = el.querySelector("legend");
      return legend ? clean(textOf(legend, true)) : "";
    }
    if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) return "";
    return clean(textOf(el, true));
  };

  interface T {
    readonly role?: string;
    readonly name?: string;
    readonly exact?: boolean;
    readonly within?: T;
  }
  const matches = (el: Element, t: T): boolean => {
    if (t.role !== undefined && roleOf(el) !== t.role) return false;
    if (t.name === undefined) return true;
    const name = nameOf(el);
    return t.exact === true ? name === t.name : name.toLowerCase().includes(t.name.toLowerCase());
  };
  const search = (t: T): Element[] => {
    const roots = t.within === undefined ? [document.body] : search(t.within);
    const out: Element[] = [];
    const visit = (el: Element): void => {
      if (!shown(el)) return;
      if (matches(el, t)) out.push(el);
      for (const c of flat(el)) if (c instanceof Element) visit(c);
    };
    for (const r of roots) for (const c of flat(r)) if (c instanceof Element) visit(c);
    return out;
  };

  /** The rendered parent. */
  const up = (n: Node): Node | null => {
    if (n instanceof ShadowRoot) return n.host;
    return (n as Partial<Element>).assignedSlot ?? n.parentNode;
  };
  const within = (n: Node | null, root: Element): boolean => {
    for (let c = n; c !== null; c = up(c)) if (c === root) return true;
    return false;
  };
  const at = (x: number, y: number): Element | null => {
    let el = document.elementFromPoint(x, y);
    for (let next = el; next?.shadowRoot; ) {
      next = next.shadowRoot.elementFromPoint(x, y);
      if (next === null || next === el) break;
      el = next;
    }
    return el;
  };
  /** Text slotted into a shadow tree is reported as its host, although the click goes through that tree. */
  const hits = (hit: Element | null, el: Element): boolean => hit !== null && (within(hit, el) || (hit.shadowRoot !== null && within(el, hit)));
  const active = (): Element | null => {
    let a = document.activeElement;
    while (a?.shadowRoot?.activeElement) a = a.shadowRoot.activeElement;
    return a;
  };
  const describe = (el: Element): string => `${el.localName}${el.className === "" || typeof el.className !== "string" ? "" : `.${el.className.replace(/\s+/g, ".")}`}`;

  const args = JSON.parse(json) as { op: string; target?: T; within?: T };
  const all = args.target === undefined ? [] : search(args.target);
  const el = all[0];
  switch (args.op) {
    case "find": {
      if (!el) return "null";
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
      const r = el.getBoundingClientRect();
      const [x, y] = [Math.round(r.x + r.width / 2), Math.round(r.y + r.height / 2)];
      const hit = at(x, y);
      const field = el as Partial<HTMLInputElement>;
      return JSON.stringify({
        role: roleOf(el),
        name: nameOf(el),
        text: clean(textOf(el, false)),
        value: typeof field.value === "string" ? field.value : "",
        checked: field.checked === true,
        disabled: field.disabled === true || el.getAttribute("aria-disabled") === "true",
        aria: Object.fromEntries([...el.attributes].filter((a) => a.name.startsWith("aria-")).map((a) => [a.name.slice(5), a.value])),
        x,
        y,
        covered: hits(hit, el) ? undefined : hit === null ? "nothing (outside the viewport)" : describe(hit),
      });
    }
    case "names":
      return JSON.stringify(all.map(nameOf));
    case "count":
      return JSON.stringify(all.length);
    case "focus":
      (el as HTMLElement | undefined)?.focus();
      return JSON.stringify(el !== undefined && within(active(), el));
    case "active": {
      const a = active();
      const root = args.within === undefined ? undefined : search(args.within)[0];
      return JSON.stringify({ role: a ? roleOf(a) : "", name: a && a !== document.body ? nameOf(a) : "", inside: a !== null && root !== undefined && within(a, root) });
    }
    case "text":
      return JSON.stringify(clean(textOf(el ?? document.body, false)));
    case "overflow": {
      const d = document.documentElement;
      return JSON.stringify(d.scrollWidth - d.clientWidth);
    }
    default:
      throw new Error(`unknown operation ${args.op}`);
  }
}
