// @vitest-environment node
// Checks the hand-written M2 clients against the frozen docs/contracts/openapi/m2.yaml (contract M2 §8.8): the same
// operations, parameters, body fields and flags, and decoders that know every property. The YAML is read by a small
// reader for the subset the document uses, so no YAML dependency is added; it throws on anything else.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ADMIN_ROUTES, decodeAdminUser, decodeTenantPolicy } from "./admin";
import { OPERATION_ROUTES, decodeOperation, pathParams, type ApiRoute } from "./consistent";
import { DIRECTORY_ROUTES, decodeDirectoryGroup, decodeDirectoryUser } from "./directory";
import { RESOURCE_ROUTES, decodeResource, decodeSpace, decodeSpacePolicy } from "./resources";
import { SHARING_ROUTES, decodeLinkShare, decodeShare } from "./sharing";

type Yaml = string | Yaml[] | { [k: string]: Yaml };
type YamlMap = Record<string, Yaml>;

function parseYaml(source: string): Yaml {
  const lines = source
    .split("\n")
    .filter((l) => l.trim().length > 0 && !l.trim().startsWith("#"))
    .map((l) => ({ indent: l.length - l.trimStart().length, text: l.trim() }));
  let at = 0;

  const flow = (text: string): Yaml => {
    let i = 0;
    const space = (): void => {
      while (text[i] === " ") i++;
    };
    const quoted = (): string => {
      const q = text[i++]!;
      let out = "";
      for (; i < text.length; i++) {
        if (text[i] !== q) out += text[i]!;
        else if (q === "'" && text[i + 1] === "'") out += text[++i]!;
        else break;
      }
      i++;
      return out;
    };
    const plain = (stop: RegExp): string => {
      const start = i;
      while (i < text.length && !stop.test(text.slice(i, i + 2))) i++;
      return text.slice(start, i).trim();
    };
    const value = (): Yaml => {
      space();
      const c = text[i];
      if (c === "'" || c === '"') return quoted();
      if (c === "[") {
        const out: Yaml[] = [];
        i++;
        space();
        while (text[i] !== "]") {
          if (i >= text.length) throw new Error(`open list: ${text}`);
          out.push(value());
          space();
          if (text[i] === ",") i++;
          space();
        }
        i++;
        return out;
      }
      if (c === "{") {
        const out: YamlMap = {};
        i++;
        space();
        while (text[i] !== "}") {
          if (i >= text.length) throw new Error(`open map: ${text}`);
          const key = text[i] === "'" || text[i] === '"' ? quoted() : plain(/^(:( |$)|[,}])/);
          space();
          // An unquoted comma in a description leaves a key without a value, as YAML has it.
          out[key] = text[i] === ":" ? (i++, value()) : "";
          space();
          if (text[i] === ",") i++;
          space();
        }
        i++;
        return out;
      }
      return plain(/^[,\]}]/);
    };
    const v = value();
    space();
    if (i !== text.length) throw new Error(`trailing text: ${text}`);
    return v;
  };
  const scalar = (text: string): Yaml => (/^[[{'"]/.test(text) ? flow(text) : text);

  const block = (indent: number): Yaml => {
    if (lines[at]!.text.startsWith("- ")) {
      const out: Yaml[] = [];
      while (lines[at]?.indent === indent && lines[at]!.text.startsWith("- ")) {
        const rest = lines[at]!.text.slice(2);
        if (/^[[{'"]/.test(rest) || !/^[$\w-]+:(\s|$)/.test(rest)) {
          out.push(scalar(rest));
          at++;
        } else {
          lines[at] = { indent: indent + 2, text: rest };
          out.push(block(indent + 2));
        }
      }
      return out;
    }
    const out: YamlMap = {};
    while (lines[at]?.indent === indent && !lines[at]!.text.startsWith("- ")) {
      const m = /^(?:'([^']*)'|([^\s:'"][^:]*)):(?:\s+(.*))?$/.exec(lines[at]!.text);
      if (!m) throw new Error(`not a map entry: ${lines[at]!.text}`);
      const key = m[1] ?? m[2]!;
      at++;
      if (m[3] === "|") {
        while (lines[at] && lines[at]!.indent > indent) at++;
        out[key] = "";
      } else if (m[3] !== undefined) {
        out[key] = scalar(m[3]);
      } else {
        const next = lines[at];
        out[key] = next && (next.indent > indent || (next.indent === indent && next.text.startsWith("- "))) ? block(next.indent) : "";
      }
    }
    return out;
  };
  const doc = block(0);
  if (at !== lines.length) throw new Error(`stopped at: ${lines[at]!.text}`);
  return doc;
}

const doc = parseYaml(readFileSync(fileURLToPath(new URL("../../../../docs/contracts/openapi/m2.yaml", import.meta.url)), "utf8")) as YamlMap;

const map = (v: Yaml | undefined): YamlMap => (typeof v === "object" && !Array.isArray(v) ? v : {});
const arr = (v: Yaml | undefined): Yaml[] => (Array.isArray(v) ? v : []);

/** Follows `$ref` and merges `allOf`. */
function resolve(v: Yaml | undefined): YamlMap {
  let m = map(v);
  while (typeof m.$ref === "string") {
    const steps = m.$ref.slice(2).split("/");
    m = map(steps.reduce<Yaml>((d, k) => map(d)[k]!, doc));
  }
  const parts = arr(m.allOf).map(resolve);
  if (parts.length === 0) return m;
  return {
    required: parts.flatMap((p) => arr(p.required)),
    properties: Object.assign({}, ...parts.map((p) => map(p.properties))) as YamlMap,
  };
}

const schema = (name: string): { required: string[]; properties: string[] } => {
  const s = resolve({ $ref: `#/components/schemas/${name}` });
  return { required: arr(s.required) as string[], properties: Object.keys(map(s.properties)) };
};

interface Op {
  readonly method: string;
  readonly path: string;
  readonly op: YamlMap;
  readonly params: YamlMap[];
}

const ops = new Map<string, Op>();
for (const [path, item] of Object.entries(map(doc.paths))) {
  for (const [verb, raw] of Object.entries(map(item))) {
    if (verb === "parameters") continue;
    const op = map(raw);
    const params = [...arr(map(item).parameters), ...arr(op.parameters)].map(resolve);
    ops.set(op.operationId as string, { method: verb.toUpperCase(), path, op, params });
  }
}
const isM2 = (o: Op): boolean => o.path !== "/openapi.json" && !/^\/(auth|me)(\/|$)/.test(o.path);

const routes: Record<string, ApiRoute> = { ...RESOURCE_ROUTES, ...OPERATION_ROUTES, ...SHARING_ROUTES, ...DIRECTORY_ROUTES, ...ADMIN_ROUTES };

describe("M2 clients against m2.yaml", () => {
  it("cover every M2 operation and nothing else", () => {
    const frozen = [...ops].filter(([, o]) => isM2(o)).map(([id]) => id);
    expect(frozen.length).toBeGreaterThan(40);
    expect(Object.keys(routes).sort()).toEqual(frozen.sort());
  });

  for (const [id, route] of Object.entries(routes)) {
    it(`${id} has the frozen method, path, parameters, body and flags`, () => {
      const o = ops.get(id)!;
      const named = (where: string): string[] => o.params.filter((p) => p.in === where).map((p) => p.name as string);
      expect(`${route.method} ${route.path}`).toBe(`${o.method} ${o.path}`);
      expect(pathParams(route.path)).toEqual(named("path"));
      expect([...(route.query ?? [])].sort()).toEqual(named("query").sort());
      expect(named("header").sort()).toEqual(
        [
          ...(route.ctx ? ["Cs-Consistency-Token"] : []),
          ...(route.idempotent ? ["Idempotency-Key"] : []),
          ...(route.ifMatch ? ["If-Match"] : []),
        ].sort(),
      );
      expect(o.op["x-cs-ctx"] === "true").toBe(route.ctx === true);
      expect(o.op["x-cs-ctx-out"] === "true").toBe(route.ctxOut === true);
      const body = resolve(map(map(map(o.op.requestBody).content)["application/json"]).schema);
      const required = arr(body.required) as string[];
      const fields = Object.keys(map(body.properties))
        // Rev 20 (D17): the version of the policy travels in If-Match, "not part of a change".
        .filter((f) => !(id === "adminUpdatePolicy" && f === "version"))
        .map((f) => (required.includes(f) ? f : `${f}?`));
      expect([...(route.body ?? [])].sort()).toEqual(fields.sort());
    });
  }

  const T = "2026-12-22T10:00:00Z";
  const resource = { id: "r", urn: "u", type: "drive.folder", name: "n", parent_id: null, space_id: "s", state: "active", owner_id: "o", created_at: T, modified_at: T, version: 1, inherit: true, trashed_at: null, capabilities: ["view"], consistency_token: "c" };
  const user = { id: "u", login: "ann", display_name: null, kind: "member" };
  const cases: [string, Record<string, unknown>, (v: unknown) => object, string[]?][] = [
    ["ResourceWithContext", resource, decodeResource],
    ["Space", { ...resource, kind: "shared" }, decodeSpace],
    ["SpacePolicy", { space_id: "s", moves_in: "allow", moves_out: "deny", version: 2 }, decodeSpacePolicy],
    ["Share", { id: "s", resource_id: "r", subject: { kind: "user", id: "u" }, role: "viewer", shared_by: "o", message: null, expires_at: null, created_at: T, state: "active", consistency_token: "c" }, decodeShare],
    ["LinkShare", { id: "l", resource_id: "r", role: "viewer", audience: "tenant", has_password: false, expires_at: null, created_at: T, state: "active" }, decodeLinkShare],
    ["Operation", { id: "o", type: "resources.bulk_move", state: "committed", result: {}, progress: { done: 1, total: 2 } }, decodeOperation],
    ["DirectoryUser", user, decodeDirectoryUser],
    ["DirectoryGroup", { id: "g", name: "Staff" }, decodeDirectoryGroup],
    // `version` arrives in m2.yaml with contract rev 20 (D17); until that file is merged here it is extra.
    ["AdminUser", { ...user, state: "active", email: null, email_verified: false, version: 3 }, decodeAdminUser, ["version"]],
    ["TenantPolicy", { external_sharing: "deny", link_sharing: "allow", version: 4 }, decodeTenantPolicy, ["version"]],
  ];
  for (const [name, full, decode, ahead = []] of cases) {
    it(`the ${name} decoder knows every property and needs every required one`, () => {
      const s = schema(name);
      expect(Object.keys(full).sort()).toEqual([...new Set([...s.properties, ...ahead])].sort());
      expect(decode(full)).toEqual(full);
      for (const k of s.required) {
        // A nullable property reads as null when it is absent.
        if (full[k] === null) continue;
        const partial = Object.fromEntries(Object.entries(full).filter(([p]) => p !== k));
        expect(() => decode(partial), k).toThrow(TypeError);
      }
    });
  }
});
