import { describe, expect, it, vi } from "vitest";
import { CursorPager } from "./listing";
import { ApiError, synthesizeProblem, type Problem } from "./problem";
import type { Page } from "./resources";

function apiError(code: Problem["code"], status: number): ApiError {
  return new ApiError({ type: "x", title: code, status, code, retryable: false }, { httpStatus: status, synthesized: false, attempts: 1 });
}

describe("CursorPager", () => {
  it("pages with opaque cursors until next_cursor is null", async () => {
    const fetch = vi.fn((cursor: string | undefined): Promise<Page<number>> => {
      if (cursor === undefined) return Promise.resolve({ items: [1, 2], next_cursor: "lc1.p1.t" });
      if (cursor === "lc1.p1.t") return Promise.resolve({ items: [], next_cursor: "lc1.p2.t" });
      return Promise.resolve({ items: [3], next_cursor: null });
    });
    const p = new CursorPager(fetch);
    expect(p.pristine).toBe(true);
    expect((await p.loadMore()).items).toEqual([1, 2]);
    // An empty page with a cursor (candidate budget, §7.3) is not the end.
    const r2 = await p.loadMore();
    expect(r2).toEqual({ items: [1, 2], restarted: false, done: false });
    const r3 = await p.loadMore();
    expect(r3).toEqual({ items: [1, 2, 3], restarted: false, done: true });
    expect(fetch.mock.calls.map((c) => c[0])).toEqual([undefined, "lc1.p1.t", "lc1.p2.t"]);
    // Done: no more requests.
    await p.loadMore();
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it("restarts the listing on cursor_expired, discarding loaded items", async () => {
    let first = true;
    const fetch = vi.fn((cursor: string | undefined): Promise<Page<string>> => {
      if (cursor === undefined) {
        const items = first ? ["a", "b"] : ["a2", "b2"];
        first = false;
        return Promise.resolve({ items, next_cursor: "lc1.old.t" });
      }
      return Promise.reject(apiError("cursor_expired", 410));
    });
    const p = new CursorPager(fetch);
    await p.loadMore();
    const r = await p.loadMore();
    expect(r).toEqual({ items: ["a2", "b2"], restarted: true, done: false });
    expect(p.restartCount).toBe(1);
    expect(fetch.mock.calls.map((c) => c[0])).toEqual([undefined, "lc1.old.t", undefined]);
  });

  it("surfaces cursor_invalid and other errors without restarting", async () => {
    const fetch = vi
      .fn<(cursor: string | undefined) => Promise<Page<string>>>()
      .mockResolvedValueOnce({ items: ["a"], next_cursor: "lc1.x.t" })
      .mockRejectedValueOnce(new ApiError({ ...synthesizeProblem("internal"), code: "invalid_request", status: 400, retryable: false, errors: [{ pointer: "", code: "cursor_invalid" }] }, { synthesized: false, attempts: 1 }));
    const p = new CursorPager(fetch);
    await p.loadMore();
    await expect(p.loadMore()).rejects.toBeInstanceOf(ApiError);
    expect(p.items).toEqual(["a"]);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("does not restart when the first page itself fails", async () => {
    const fetch = vi.fn((): Promise<Page<string>> => Promise.reject(apiError("cursor_expired", 410)));
    const p = new CursorPager(fetch);
    await expect(p.loadMore()).rejects.toBeInstanceOf(ApiError);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("shares one request between concurrent calls and resets", async () => {
    let resolve: ((p: Page<number>) => void) | undefined;
    const fetch = vi.fn(
      () =>
        new Promise<Page<number>>((r) => {
          resolve = r;
        }),
    );
    const p = new CursorPager(fetch);
    const a = p.loadMore();
    const b = p.loadMore();
    resolve?.({ items: [1], next_cursor: null });
    expect(await a).toBe(await b);
    expect(fetch).toHaveBeenCalledTimes(1);
    p.reset();
    expect(p.items).toEqual([]);
    expect(p.done).toBe(false);
  });
});
