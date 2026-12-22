// Consistency-context store (contract M2 §3.2–§3.4). A context is opaque here: the SDK never decodes, orders or
// merges contexts. The server merges the context a write brought into the one it returns, so the newest returned
// context stands for the whole chain of writes and one per tenant is enough.
import type { Problem } from "./problem";

/** Request and response header (§3.4). */
export const CONSISTENCY_HEADER = "Cs-Consistency-Token";
/** `errors[].code` under `invalid_request` for a context the server cannot use (§3.3, §9.2). */
export const CONTEXT_INVALID = "consistency_context_invalid";
export const CONTEXT_EXPIRED = "consistency_context_expired";

/** True for `invalid_request` saying that the request's context is malformed or has expired (§3.3). */
export function isContextRejected(problem: Problem): boolean {
  return problem.code === "invalid_request" && (problem.errors ?? []).some((e) => e.code === CONTEXT_INVALID || e.code === CONTEXT_EXPIRED);
}

/** In-memory store of the newest consistency context per tenant. Nothing is ever persisted. */
export class ConsistencyStore {
  private readonly byTenant = new Map<string, string>();
  private tail: Promise<unknown> = Promise.resolve();
  private gen = 0;

  /**
   * Bumped by {@link clear}. A request captures it before sending and records its response only if it is unchanged,
   * so a response that arrives after sign-out cannot bring a context back.
   */
  get generation(): number {
    return this.gen;
  }

  /** The context to send for `tenant`, if any. */
  get(tenant: string): string | undefined {
    return this.byTenant.get(tenant);
  }

  /** Records the context a write returned. */
  record(tenant: string, token: string): void {
    if (token.length > 0) this.byTenant.set(tenant, token);
  }

  /** Forgets `token` for `tenant`, unless a newer one has replaced it. */
  drop(tenant: string, token: string): void {
    if (this.byTenant.get(tenant) === token) this.byTenant.delete(tenant);
  }

  /** Forgets every context (sign-out). */
  clear(): void {
    this.byTenant.clear();
    this.gen++;
  }

  /**
   * Runs `write` after the writes before it have finished. A request carries one context only, so two writes at the
   * same time would return contexts of which neither covers the other.
   */
  inOrder<T>(write: () => Promise<T>): Promise<T> {
    const run = this.tail.then(write, write);
    this.tail = run.catch(() => undefined);
    return run;
  }
}

/** The part of {@link AuthSession} the store binding needs. */
export interface SessionStateSource {
  readonly state: { readonly authenticated: boolean; readonly sessionId: string | undefined };
  subscribe(listener: (state: { readonly authenticated: boolean; readonly sessionId: string | undefined }) => void): () => void;
}

/**
 * Clears `store` whenever the session ends or is replaced by another one (sign-out here or in another tab, a
 * different sign-in). Returns the unsubscribe.
 */
export function bindConsistencyStore(store: ConsistencyStore, session: SessionStateSource): () => void {
  let sid = session.state.authenticated ? session.state.sessionId : undefined;
  return session.subscribe((s) => {
    const next = s.authenticated ? s.sessionId : undefined;
    if (next === undefined || next !== sid) store.clear();
    sid = next;
  });
}
