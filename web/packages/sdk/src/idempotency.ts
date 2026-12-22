// Idempotency-Key generation (App. D.3, contract M0 §5.3 / §10).
import { isApiError } from "./problem";

/**
 * A fresh Idempotency-Key from the platform CSPRNG (crypto.randomUUID).
 * Throws when no CSPRNG is available: there is deliberately no Math.random fallback.
 */
export function idempotencyKey(): string {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c || typeof c.randomUUID !== "function") {
    throw new Error("crypto.randomUUID is unavailable; cannot generate an Idempotency-Key");
  }
  return c.randomUUID();
}

/** Contract M0 §5.3: 1..255 visible ASCII characters. */
export function isValidIdempotencyKey(key: string): boolean {
  return /^[\x21-\x7e]{1,255}$/.test(key);
}

/**
 * The Idempotency-Key of one thing the user wants done, across several clicks. The key stays the same while the
 * outcome is unknown and the input unchanged, so submitting a form again after a timeout cannot do it twice; a
 * success, a definite refusal or a changed input gets a new key.
 */
export class RetryKey {
  private key: string | undefined;
  private input = "";

  for(input: unknown): string {
    const next = JSON.stringify(input);
    if (this.key === undefined || next !== this.input) {
      this.key = idempotencyKey();
      this.input = next;
    }
    return this.key;
  }

  /** Call with the error of a failed attempt, or with nothing after a success. */
  settle(error?: unknown): void {
    if (isApiError(error) && error.problem.retryable) return;
    this.key = undefined;
    this.input = "";
  }
}
