// Fakes shaped like docs/contracts/openapi/m2.yaml, shared by the M2 client tests.
import { ApiClient } from "./client";
import { ConsistencyStore } from "./consistency";
import type { ConsistentCallerOptions } from "./consistent";
import { ApiError } from "./problem";
import { RetryPolicy, type Clock } from "./retry";

export interface Call {
  readonly method: string;
  readonly path: string;
  readonly query: URLSearchParams;
  readonly headers: Headers;
  readonly body: unknown;
}

export type Responder = (call: Call) => Response;

export const BASE = "https://cloud.example.test";
export const T = "2026-12-22T10:00:00Z";

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

export function problemBody(code: string, status: number, sub?: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const retryable = ["rate_limited", "unavailable", "timeout", "outcome_unknown", "internal"].includes(code);
  return { type: `https://errors.example.test/v1/${code}`, title: code, status, code, instance: "/", request_id: "rq", retryable, ...(sub !== undefined && { errors: [{ pointer: "", code: sub }] }), ...extra };
}

export function problem(code: string, status: number, sub?: string, extra: Record<string, unknown> = {}): Response {
  return new Response(JSON.stringify(problemBody(code, status, sub, extra)), { status, headers: { "Content-Type": "application/problem+json" } });
}

/** Answers call n with responder n; the last one repeats. */
export function fakeFetch(...responders: Responder[]): { fetch: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fn = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(input instanceof URL ? input.href : typeof input === "string" ? input : input.url);
    const call: Call = {
      method: init?.method ?? "GET",
      path: url.pathname,
      query: url.searchParams,
      headers: new Headers(init?.headers),
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const r = responders[Math.min(calls.length, responders.length) - 1];
    if (!r) throw new Error("no responder");
    return Promise.resolve(r(call));
  };
  return { fetch: fn, calls };
}

export interface FakeClock extends Clock {
  t: number;
  sleeps: number[];
}

/** Sleeping moves the time on at once. */
export function fakeClock(): FakeClock {
  const c: FakeClock = {
    t: 0,
    sleeps: [],
    now: () => c.t,
    sleep: (ms) => {
      c.sleeps.push(ms);
      c.t += ms;
      return Promise.resolve();
    },
  };
  return c;
}

export function setup(...responders: Responder[]): { opts: ConsistentCallerOptions; calls: Call[]; store: ConsistencyStore; clock: FakeClock } {
  const { fetch, calls } = fakeFetch(...responders);
  const clock = fakeClock();
  const store = new ConsistencyStore();
  const client = new ApiClient({ baseUrl: BASE, fetch, clock, retryPolicy: new RetryPolicy({ random: () => 0.5 }) });
  let n = 0;
  return { opts: { client, store, tenant: () => "t1", clock, idempotencyKeyFactory: () => `key-${++n}` }, calls, store, clock };
}

export async function rejection(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof ApiError) return e;
    throw e;
  }
  throw new Error("expected a rejection");
}

export const SPACE_ID = "0190c1d2-0000-7000-8000-000000000001";
export const FOLDER_ID = "0190c1d2-0000-7000-8000-000000000010";
export const TENANT_ID = "0190c1d2-0000-7000-8000-0000000000aa";

export const FOLDER = {
  id: FOLDER_ID,
  urn: `cs:${TENANT_ID}:drive.folder:${FOLDER_ID}`,
  type: "drive.folder",
  name: "Reports",
  parent_id: SPACE_ID,
  space_id: SPACE_ID,
  state: "active",
  owner_id: "0190c1d2-0000-7000-8000-0000000000b1",
  created_at: T,
  modified_at: T,
  version: 4,
  inherit: true,
  trashed_at: null,
  capabilities: ["view", "view_shares", "edit"],
};
