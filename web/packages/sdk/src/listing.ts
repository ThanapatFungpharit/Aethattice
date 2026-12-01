// Cursor paging for live listings (contract M2 §7.2, §7.3 [R19]). Cursors are opaque: the client never reads,
// builds or edits them; it only hands back the `next_cursor` of the previous page.
import { isApiError } from "./problem";
import type { Page } from "./resources";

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

/**
 * Pages through a listing with opaque cursors.
 * - {@link loadMore} fetches the next page with the last `next_cursor` (the first page without one).
 * - `cursor_expired` (§7.2 [R19]: the position is no longer valid): the listing restarts — items loaded so far
 *   are discarded and the first page is fetched again — once per call. Any other error is surfaced unchanged
 *   (`cursor_invalid` included: restarting would hide a client bug or tampering).
 * - A page may be empty and still carry a `next_cursor` (§7.3 [R17] candidate budget); the pager does not skip
 *   it automatically, callers decide whether to load more.
 * - Calls are serialized: a second call while one is in flight returns the same promise.
 */
export class CursorPager<T> {
  private readonly fetchPage: PageFetcher<T>;
  private loaded: T[] = [];
  private cursor: string | undefined;
  private started = false;
  private finished = false;
  private inFlight: Promise<PagerResult<T>> | undefined;
  private restarts = 0;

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

  /** True before the first page has loaded. */
  get pristine(): boolean {
    return !this.started;
  }

  /** How many times the listing restarted after `cursor_expired`. */
  get restartCount(): number {
    return this.restarts;
  }

  /** Forgets everything; the next {@link loadMore} fetches the first page. */
  reset(): void {
    this.loaded = [];
    this.cursor = undefined;
    this.started = false;
    this.finished = false;
  }

  loadMore(signal?: AbortSignal): Promise<PagerResult<T>> {
    this.inFlight ??= this.load(signal).finally(() => {
      this.inFlight = undefined;
    });
    return this.inFlight;
  }

  private async load(signal: AbortSignal | undefined): Promise<PagerResult<T>> {
    if (this.finished) return { items: this.loaded, restarted: false, done: true };
    let restarted = false;
    let page: Page<T>;
    try {
      page = await this.fetchPage(this.started ? this.cursor : undefined, signal);
    } catch (e) {
      if (!(isApiError(e) && e.problem.code === "cursor_expired" && this.started)) throw e;
      this.reset();
      this.restarts++;
      restarted = true;
      page = await this.fetchPage(undefined, signal);
    }
    this.started = true;
    this.loaded = [...this.loaded, ...page.items];
    this.cursor = page.next_cursor ?? undefined;
    this.finished = page.next_cursor === null;
    return { items: this.loaded, restarted, done: this.finished };
  }
}
