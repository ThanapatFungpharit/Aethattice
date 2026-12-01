// Consistency-token store (contract M2 §6.3, §14 [R11] [R19]).
// The tokens are opaque here: the SDK never decodes, orders or merges them. The server merges the requirements a
// request carries into the context it returns, so the store only has to remember which tokens each response
// supersedes.
import type { Problem } from "./problem";

/** Request and response header (§6.3). */
export const CONSISTENCY_HEADER = "CS-Consistency";
/** At most this many tokens travel in one `CS-Consistency` header (§6.3). */
export const MAX_CONSISTENCY_TOKENS = 4;
/** `errors[].code` under `invalid_request` for a rejected token (§18). */
export const CONSISTENCY_TOKEN_INVALID = "consistency_token_invalid";

/** True for `invalid_request` with an `errors[]` entry `consistency_token_invalid` (§6.3, §18). */
export function isConsistencyTokenInvalid(problem: Problem): boolean {
  return problem.code === "invalid_request" && (problem.errors ?? []).some((e) => e.code === CONSISTENCY_TOKEN_INVALID);
}

/** Telemetry event: tokens were dropped after `consistency_token_invalid` ([R19]). Never carries token values. */
export interface ConsistencyTelemetryEvent {
  readonly kind: "consistency_tokens_dropped";
  readonly count: number;
  /** True when the request was a read and is retried once without the dropped tokens. */
  readonly retried: boolean;
}

export type ConsistencyTelemetry = (event: ConsistencyTelemetryEvent) => void;

/**
 * In-memory store of consistency contexts, per tenant ([R11]).
 * - Holds the tokens returned by writes whose responses have not been superseded yet, in arrival order.
 * - {@link select} returns at most 4 of them for a request: the most recently arrived ones. Arrival order is a
 *   local fact; the store never orders by `iat` (which is an expiry check only, §6.3).
 * - {@link supersede}: the response to a request that sent tokens S returned the merged context M, so every token
 *   in S is replaced by M.
 * - {@link drop}: tokens rejected with `consistency_token_invalid` are removed ([R19]).
 * - {@link clear}: everything is forgotten on sign-out. Nothing is ever persisted.
 */
export class ConsistencyStore {
  private readonly byTenant = new Map<string, string[]>();
  private gen = 0;

  /**
   * Bumped by {@link clear}. A request captures it before sending and records its response only if it is unchanged,
   * so a response that arrives after sign-out cannot bring a token back.
   */
  get generation(): number {
    return this.gen;
  }

  /** Tokens to send for `tenant`, at most {@link MAX_CONSISTENCY_TOKENS}, newest arrival first. */
  select(tenant: string): string[] {
    const held = this.byTenant.get(tenant) ?? [];
    return held.slice(-MAX_CONSISTENCY_TOKENS).reverse();
  }

  /** Every token held for `tenant` (arrival order). */
  held(tenant: string): readonly string[] {
    return [...(this.byTenant.get(tenant) ?? [])];
  }

  /** Records the merged context `merged` returned by a request that sent `sent`. */
  supersede(tenant: string, sent: readonly string[], merged: string): void {
    if (merged.length === 0) return;
    const remove = new Set(sent);
    remove.add(merged);
    const kept = (this.byTenant.get(tenant) ?? []).filter((t) => !remove.has(t));
    kept.push(merged);
    this.byTenant.set(tenant, kept);
  }

  /** Removes `tokens` for `tenant`. Returns how many were held. */
  drop(tenant: string, tokens: readonly string[]): number {
    const held = this.byTenant.get(tenant);
    if (!held) return 0;
    const remove = new Set(tokens);
    const kept = held.filter((t) => !remove.has(t));
    if (kept.length === 0) this.byTenant.delete(tenant);
    else this.byTenant.set(tenant, kept);
    return held.length - kept.length;
  }

  /** Forgets every token of every tenant (sign-out). */
  clear(): void {
    this.byTenant.clear();
    this.gen++;
  }

  /** Number of tenants with held tokens (tests, diagnostics). */
  get tenantCount(): number {
    return this.byTenant.size;
  }
}

/** The part of {@link AuthSession} the store binding needs. */
export interface SessionStateSource {
  readonly state: { readonly authenticated: boolean; readonly sessionId: string | undefined };
  subscribe(listener: (state: { readonly authenticated: boolean; readonly sessionId: string | undefined }) => void): () => void;
}

/**
 * Clears `store` whenever the session ends or is replaced by another one (sign-out here or in another tab, a
 * different sign-in). Tokens name their subject, so they are useless to any other session. Returns the unsubscribe.
 */
export function bindConsistencyStore(store: ConsistencyStore, session: SessionStateSource): () => void {
  let sid = session.state.authenticated ? session.state.sessionId : undefined;
  return session.subscribe((s) => {
    const next = s.authenticated ? s.sessionId : undefined;
    if (next === undefined || next !== sid) store.clear();
    sid = next;
  });
}
