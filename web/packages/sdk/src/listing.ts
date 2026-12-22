// Cursor paging for live listings (contract M2 §6). Cursors are opaque: the client never reads, builds or edits
// them; it only hands back the `next_cursor` of the previous page.
import type { Page } from "./consistent";
import { hasErrorDetail, isApiError } from "./problem";

/** Fetches one page; `cursor` is undefined for the first page. */
export type PageFetcher<T> = (cursor: string | undefined, signal?: AbortSignal) => Promise<Page<T>>;

export interface PagerResult<T> {
  /** Every item loaded so far, in server order. */
  readonly items: readonly T[];
  /** True when the listing was restarted because the cursor expired: earlier items were discarded. */
  readonly restarted: boolean;
  /** True when the server returned no `next_cursor`. */
  readonly done: boolean;
}

/** `invalid_request` with `cursor_invalid`: the cursor expired or cannot be read; start the listing again (§6). */
export function isCursorInvalid(e: unknown): boolean {
  return isApiError(e) && e.problem.code === "invalid_request" && hasErrorDetail(e.problem, "cursor_invalid");
}

/** Pages without items to walk past in one call: the scan budget can end a page before it finds a visible entry. */
export const MAX_EMPTY_PAGES = 5;

/**
 * Pages through a listing with opaque cursors.
 * - {@link loadMore} fetches the next page with the last `next_cursor` (the first page without one).
 * - `cursor_invalid`: the listing restarts once per call; items loaded so far are discarded.
 * - A page may be empty and still carry a `next_cursor` (§6 `[R19]`): up to {@link MAX_EMPTY_PAGES} are walked past.
 * - Calls are serialized: a second call while one is in flight returns the same promise.
 */
export class CursorPager<T> {
  private readonly fetchPage: PageFetcher<T>;
  private loaded: T[] = [];
  private cursor: string | undefined;
  private finished = false;
  private inFlight: Promise<PagerResult<T>> | undefined;

  constructor(fetchPage: PageFetcher<T>) {
    this.fetchPage = fetchPage;
  }

  get items(): readonly T[] {
    return this.loaded;
  }

  /** True when the last page has been loaded. */
  get done(): boolean {
    return this.finished;
  }

  loadMore(signal?: AbortSignal): Promise<PagerResult<T>> {
    this.inFlight ??= this.load(signal).finally(() => {
      this.inFlight = undefined;
    });
    return this.inFlight;
  }

  private async load(signal: AbortSignal | undefined): Promise<PagerResult<T>> {
    let restarted = false;
    for (let n = 0; n <= MAX_EMPTY_PAGES && !this.finished; n++) {
      let page: Page<T>;
      try {
        page = await this.fetchPage(this.cursor, signal);
      } catch (e) {
        if (restarted || this.cursor === undefined || !isCursorInvalid(e)) throw e;
        this.loaded = [];
        this.cursor = undefined;
        restarted = true;
        continue;
      }
      this.loaded = [...this.loaded, ...page.items];
      this.cursor = page.next_cursor ?? undefined;
      this.finished = page.next_cursor === null;
      if (page.items.length > 0) break;
    }
    return { items: this.loaded, restarted, done: this.finished };
  }
}

/** Every item of a listing the contract bounds (a resource's shares, a group's members), at most `maxPages` pages. */
export async function collectPages<T>(fetchPage: PageFetcher<T>, maxPages: number, signal?: AbortSignal): Promise<{ items: T[]; complete: boolean }> {
  const items: T[] = [];
  let cursor: string | undefined;
  for (let n = 0; n < maxPages; n++) {
    const page = await fetchPage(cursor, signal);
    items.push(...page.items);
    if (page.next_cursor === null) return { items, complete: true };
    cursor = page.next_cursor;
  }
  return { items, complete: false };
}
