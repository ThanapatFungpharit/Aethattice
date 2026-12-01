// @vitest-environment node
// Checks the hand-written M2 clients against docs/contracts/openapi/m2.yaml (contract M2 §14: "typed clients
// generated from or checked against m2.yaml"). The YAML is read with a small purpose-built reader for the
// document's fixed layout (paths → method → parameters / requestBody / responses; components.schemas →
// required / properties), so no YAML dependency is added; it fails loudly when the layout changes.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { isWriteMethod, type HttpMethod } from "./client";
import { REQUEST_BODY_FIELDS, RESOURCE_ROUTES, decodeResource } from "./resources";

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

const M2_PREFIXES = ["/api/v2/resources", "/api/v2/spaces", "/api/v2/operations"];
const ops = parseOps().filter((o) => M2_PREFIXES.some((p) => o.path.startsWith(p)));
const schemas = parseSchemas();
const routes = Object.entries(RESOURCE_ROUTES);

describe("M2 clients vs m2.yaml", () => {
  it("reads the document", () => {
    expect(ops.length).toBeGreaterThanOrEqual(13);
    expect(schemas.get("Resource")?.required).toContain("urn");
  });

  it("covers every M2 resource, space, listing, trash and operation route, and nothing else", () => {
    const inYaml = ops.map((o) => `${o.method} ${o.path}`).sort();
    const inSdk = routes.map(([, r]) => `${r.method} ${r.path}`).sort();
    expect(inSdk).toEqual(inYaml);
  });

  for (const [id, route] of routes) {
    describe(id, () => {
      const op = (): Op => {
        const found = ops.find((o) => o.method === route.method && o.path === route.path);
        if (!found) throw new Error(`${route.method} ${route.path} not in m2.yaml`);
        return found;
      };
      const refs = (): string[] => op().params.flatMap((p) => (p.ref !== undefined ? [p.ref.split("/").pop() ?? ""] : []));

      it("has the same query parameters", () => {
        const q = op().params.filter((p) => p.in === "query").map((p) => p.name).sort();
        expect([...route.query].sort()).toEqual(q);
      });

      it("has the same path parameters", () => {
        const pp = op().params.filter((p) => p.in === "path").map((p) => p.name);
        expect(pp).toEqual(route.path.includes("{id}") ? ["id"] : []);
      });

      it("sends CS-Consistency, and Idempotency-Key exactly on writes", () => {
        expect(refs()).toContain("Consistency");
        expect(refs().includes("IdempotencyKey")).toBe(isWriteMethod(route.method));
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
    for (const [name, body] of Object.entries(REQUEST_BODY_FIELDS)) {
      const s = schemas.get(name);
      expect(s, name).toBeDefined();
      expect([...body.fields].sort(), name).toEqual([...(s?.properties ?? [])].sort());
      expect([...body.required].sort(), name).toEqual([...(s?.required ?? [])].sort());
    }
    const bodies = new Set(routes.map(([, r]) => r.body).filter((b): b is string => b !== null));
    expect([...bodies].sort()).toEqual(Object.keys(REQUEST_BODY_FIELDS).sort());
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
});
