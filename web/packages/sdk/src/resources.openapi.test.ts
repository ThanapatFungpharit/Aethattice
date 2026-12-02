// @vitest-environment node
// Checks the hand-written M2 clients against docs/contracts/openapi/m2.yaml (contract M2 §14: "typed clients
// generated from or checked against m2.yaml"). The YAML is read with a small purpose-built reader for the
// document's fixed layout (paths → method → parameters / requestBody / responses; components.schemas →
// required / properties), so no YAML dependency is added; it fails loudly when the layout changes.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { HttpMethod } from "./client";
import { ADMIN_BODY_FIELDS, ADMIN_ROUTES } from "./admin";
import { pathParams, sendsConsistency, sendsIdempotencyKey, type ApiRoute } from "./consistent";
import { DIRECTORY_ROUTES } from "./directory";
import { REQUEST_BODY_FIELDS, RESOURCE_ROUTES, decodeResource } from "./resources";
import { SHARING_BODY_FIELDS, SHARING_ROUTES, decodeLink, decodeShare } from "./sharing";

interface Op {
  method: HttpMethod;
  path: string;
  params: { ref?: string; name?: string; in?: string }[];
  requestSchema: string | undefined;
  responses: Map<number, string | undefined>;
}

interface Schema {
  required: string[];
  properties: string[];
}

const yamlPath = fileURLToPath(new URL("../../../../docs/contracts/openapi/m2.yaml", import.meta.url));
const lines = readFileSync(yamlPath, "utf8").split("\n");

function parseOps(): Op[] {
  const ops: Op[] = [];
  let path: string | undefined;
  let op: Op | undefined;
  let section: "params" | "request" | "responses" | undefined;
  let status: number | undefined;
  let inPaths = false;
  for (const line of lines) {
    if (line === "paths:") {
      inPaths = true;
      continue;
    }
    if (!inPaths) continue;
    if (/^\S/.test(line)) break; // next top-level key (components:)
    let m: RegExpExecArray | null;
    if ((m = /^ {2}(\/\S+):$/.exec(line))) {
      path = m[1];
      continue;
    }
    if ((m = /^ {4}(get|post|put|patch|delete):$/.exec(line)) && path !== undefined) {
      op = { method: m[1]!.toUpperCase() as HttpMethod, path, params: [], requestSchema: undefined, responses: new Map() };
      ops.push(op);
      section = undefined;
      continue;
    }
    if (!op) continue;
    if ((m = /^ {6}(\w+):/.exec(line))) {
      section = m[1] === "parameters" ? "params" : m[1] === "requestBody" ? "request" : m[1] === "responses" ? "responses" : undefined;
      continue;
    }
    if (section === "params" && (m = /^ {8}- (\{.*\})$/.exec(line))) {
      const p = JSON.parse(m[1]!) as { $ref?: string; name?: string; in?: string };
      op.params.push({ ...(p.$ref !== undefined && { ref: p.$ref }), ...(p.name !== undefined && { name: p.name }), ...(p.in !== undefined && { in: p.in }) });
      continue;
    }
    const schemaRef = /schema: \{\$ref: '#\/components\/schemas\/(\w+)'\}/.exec(line);
    if (section === "request" && schemaRef) op.requestSchema = schemaRef[1];
    if (section === "responses") {
      if ((m = /^ {8}'(\d{3})':$/.exec(line))) {
        status = Number(m[1]);
        op.responses.set(status, undefined);
      } else if (schemaRef && status !== undefined) {
        op.responses.set(status, schemaRef[1]);
      }
    }
  }
  return ops;
}

function parseSchemas(): Map<string, Schema> {
  const out = new Map<string, Schema>();
  let inSchemas = false;
  let cur: Schema | undefined;
  let inProps = false;
  for (const line of lines) {
    if (line === "  schemas:") {
      inSchemas = true;
      continue;
    }
    if (!inSchemas) continue;
    if (/^ {0,3}\S/.test(line)) break;
    let m: RegExpExecArray | null;
    if ((m = /^ {4}(\w+):$/.exec(line))) {
      cur = { required: [], properties: [] };
      out.set(m[1]!, cur);
      inProps = false;
      continue;
    }
    if (!cur) continue;
    if ((m = /^ {6}required: \[(.*)\]$/.exec(line))) {
      cur.required = m[1]!.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
      continue;
    }
    if (/^ {6}properties:$/.test(line)) {
      inProps = true;
      continue;
    }
    if (/^ {6}\S/.test(line)) {
      inProps = false;
      continue;
    }
    if (inProps && (m = /^ {8}(\w+):/.exec(line))) cur.properties.push(m[1]!);
  }
  return out;
}

/** Routes the M1 clients cover (auth.ts, identity.ts, account.ts, webauthn.ts; checked by their own tests). */
function isM1Route(path: string): boolean {
  return path.startsWith("/api/v2/auth/") || path === "/api/v2/me" || path.startsWith("/api/v2/me/");
}
const ops = parseOps().filter((o) => o.path.startsWith("/api/v2/") && !isM1Route(o.path));
const schemas = parseSchemas();
/** Every M2 client route table, by category. */
const TABLES: Readonly<Record<string, Readonly<Record<string, ApiRoute>>>> = {
  resources: RESOURCE_ROUTES,
  sharing: SHARING_ROUTES,
  directory: DIRECTORY_ROUTES,
  admin: ADMIN_ROUTES,
};
const routes: [string, ApiRoute][] = Object.entries(TABLES).flatMap(([cat, table]) => Object.entries(table).map(([id, r]): [string, ApiRoute] => [`${cat}.${id}`, r]));
const BODY_FIELDS = { ...REQUEST_BODY_FIELDS, ...SHARING_BODY_FIELDS, ...ADMIN_BODY_FIELDS };

/**
 * Known m2.yaml defects, where the client follows the contract text (and the server) instead of the YAML parameter
 * list. Each is reported to the TL for a YAML fix; the test fails if the YAML changes so that an entry is stale.
 * - directory: contract §10 says `?query=&cursor=`; the YAML declares `query` with `in: path` and omits `cursor`.
 * - removeGroupMember: the YAML summary names `?kind=user|group`, but the parameter list omits it.
 */
const YAML_DEVIATIONS: Readonly<Record<string, { readonly extraQuery: readonly string[]; readonly notPath: readonly string[] }>> = {
  "GET /api/v2/directory/users": { extraQuery: ["query", "cursor"], notPath: ["query"] },
  "GET /api/v2/directory/groups": { extraQuery: ["query", "cursor"], notPath: ["query"] },
  "DELETE /api/v2/admin/groups/{id}/members/{member}": { extraQuery: ["kind"], notPath: [] },
};

describe("M2 clients vs m2.yaml", () => {
  it("reads the document", () => {
    expect(ops.length).toBeGreaterThanOrEqual(13 + 11 + 3 + 21);
    expect(schemas.get("Resource")?.required).toContain("urn");
  });

  it("covers every /api/v2 route except M1's auth and account routes, and nothing else", () => {
    const inYaml = ops.map((o) => `${o.method} ${o.path}`).sort();
    const inSdk = routes.map(([, r]) => `${r.method} ${r.path}`).sort();
    expect(inSdk).toEqual(inYaml);
    expect(new Set(inSdk).size).toBe(inSdk.length);
  });

  it("every known YAML deviation is still present (remove the entry once m2.yaml is fixed)", () => {
    for (const [key, dev] of Object.entries(YAML_DEVIATIONS)) {
      const o = ops.find((x) => `${x.method} ${x.path}` === key);
      expect(o, key).toBeDefined();
      const q = o?.params.filter((p) => p.in === "query").map((p) => p.name) ?? [];
      const pp = o?.params.filter((p) => p.in === "path").map((p) => p.name) ?? [];
      for (const name of dev.extraQuery) expect(q, `${key} ${name}`).not.toContain(name);
      for (const name of dev.notPath) expect(pp, `${key} ${name}`).toContain(name);
    }
  });

  for (const [id, route] of routes) {
    describe(id, () => {
      const op = (): Op => {
        const found = ops.find((o) => o.method === route.method && o.path === route.path);
        if (!found) throw new Error(`${route.method} ${route.path} not in m2.yaml`);
        return found;
      };
      const refs = (): string[] => op().params.flatMap((p) => (p.ref !== undefined ? [p.ref.split("/").pop() ?? ""] : []));
      const dev = YAML_DEVIATIONS[`${route.method} ${route.path}`];

      it("has the same query parameters", () => {
        const q = op().params.filter((p) => p.in === "query").map((p) => p.name ?? "");
        expect([...route.query].sort()).toEqual([...new Set([...q, ...(dev?.extraQuery ?? [])])].sort());
      });

      it("has the same path parameters", () => {
        const pp = op().params.filter((p) => p.in === "path").map((p) => p.name ?? "").filter((n) => !(dev?.notPath ?? []).includes(n));
        expect(pp).toEqual(pathParams(route.path));
      });

      it("sends CS-Consistency and Idempotency-Key exactly where the route declares them", () => {
        expect(refs().includes("Consistency")).toBe(sendsConsistency(route));
        expect(refs().includes("IdempotencyKey")).toBe(sendsIdempotencyKey(route));
      });

      it("sends If-Match exactly where the route accepts it", () => {
        expect(refs().includes("IfMatch")).toBe(route.ifMatch);
      });

      it("has the same request body schema", () => {
        expect(op().requestSchema ?? null).toBe(route.body);
      });

      it("expects the same success status and body schema", () => {
        const successes = [...op().responses.keys()].filter((s) => s >= 200 && s < 300);
        expect(successes).toEqual([route.success]);
        expect(op().responses.get(route.success)).toBe(route.response);
      });
    });
  }

  it("request bodies use exactly the schema fields", () => {
    for (const [name, body] of Object.entries(BODY_FIELDS)) {
      const s = schemas.get(name);
      expect(s, name).toBeDefined();
      // PolicyPatch is "any subset of the TenantPolicy fields (except version)" and lists no properties itself.
      const props =
        name === "PolicyPatch" ? (schemas.get("TenantPolicy")?.properties ?? []).filter((p) => p !== "version" && p !== "consistency_token") : (s?.properties ?? []);
      expect([...body.fields].sort(), name).toEqual([...props].sort());
      expect([...body.required].sort(), name).toEqual([...(s?.required ?? [])].sort());
    }
    const bodies = new Set(routes.map(([, r]) => r.body).filter((b): b is string => b !== null));
    expect([...bodies].sort()).toEqual(Object.keys(BODY_FIELDS).sort());
  });

  it("the Resource decoder knows every schema property and rejects a body missing any required one", () => {
    const full: Record<string, unknown> = {
      id: "0190c1d2-0000-7000-8000-000000000010",
      urn: "cs:t1:devfixture.folder:0190c1d2-0000-7000-8000-000000000010",
      type: "devfixture.folder",
      name: "Reports",
      parent_id: null,
      space_id: "0190c1d2-0000-7000-8000-000000000001",
      space_kind: null,
      state: "active",
      owner_id: null,
      inherit: true,
      metadata: {},
      created_at_us: 1,
      modified_at_us: 2,
      trashed_at_us: null,
      version: 3,
      consistency_token: "tok",
    };
    const props = schemas.get("Resource")?.properties ?? [];
    expect(Object.keys(full).sort()).toEqual([...props].sort());
    expect(Object.keys(decodeResource(full)).sort()).toEqual([...props].sort());
    for (const k of schemas.get("Resource")?.required ?? []) {
      const partial = { ...full };
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
      delete partial[k];
      expect(() => decodeResource(partial), k).toThrow(TypeError);
    }
  });

  it("the Share and Link decoders know every schema property", () => {
    const share: Record<string, unknown> = {
      share_id: "s1",
      resource_id: "r1",
      role: "editor",
      subject: { kind: "user", id: "u1" },
      state: "active",
      sharer_id: "u0",
      message: null,
      expires_at_us: null,
      created_at_us: 1,
      consistency_token: "tok",
    };
    expect(Object.keys(share).sort()).toEqual([...(schemas.get("Share")?.properties ?? [])].sort());
    expect(Object.keys(decodeShare(share)).sort()).toEqual(Object.keys(share).sort());
    const link: Record<string, unknown> = {
      link_share_id: "l1",
      resource_id: "r1",
      role: "viewer",
      audience: "tenant",
      password_protected: false,
      expires_at_us: null,
      state: "active",
      version: 1,
      created_at_us: 1,
      token: null,
      consistency_token: "tok",
    };
    expect(Object.keys(link).sort()).toEqual([...(schemas.get("Link")?.properties ?? [])].sort());
    expect(Object.keys(decodeLink(link)).sort()).toEqual(Object.keys(link).sort());
  });
});
