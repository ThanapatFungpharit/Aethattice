import { describe, expect, it, vi } from "vitest";
import type { Page } from "./consistent";
import { CursorPager, MAX_EMPTY_PAGES, collectPages } from "./listing";
import { ApiError, type Problem } from "./problem";

function apiError(code: Problem["code"], status: number, sub?: string): ApiError {
  const errors = sub === undefined ? {} : { errors: [{ pointer: "", code: sub }] };
  return new ApiError({ type: "x", title: code, status, code, retryable: false, ...errors }, { httpStatus: status, synthesized: false, attempts: 1 });
}
const invalid = (): ApiError => apiError("invalid_request", 400, "cursor_invalid");

describe("CursorPager", () => {
  it("pages with opaque cursors until next_cursor is null, walking past empty pages", async () => {
    const pages: Record<string, Page<number>> = { "": { items: [1, 2], next_cursor: "a" }, a: { items: [], next_cursor: "b" }, b: { items: [3], next_cursor: null } };
    const fetch = vi.fn((cursor: string | undefined) => Promise.resolve(pages[cursor ?? ""]!));
    const p = new CursorPager(fetch);
    expect(await p.loadMore()).toEqual({ items: [1, 2], restarted: false, done: false });
    expect(await p.loadMore()).toEqual({ items: [1, 2, 3], restarted: false, done: true });
    await p.loadMore();
    expect(fetch.mock.calls.map((c) => c[0])).toEqual([undefined, "a", "b"]);
  });

  it("stops after some empty pages and lets the caller go on", async () => {
    const fetch = vi.fn((): Promise<Page<number>> => Promise.resolve({ items: [], next_cursor: "more" }));
    const p = new CursorPager(fetch);
    expect(await p.loadMore()).toEqual({ items: [], restarted: false, done: false });
    expect(fetch).toHaveBeenCalledTimes(MAX_EMPTY_PAGES + 1);
  });

  it("starts again once when the cursor is no longer valid", async () => {
    let n = 0;
    const fetch = vi.fn((cursor: string | undefined): Promise<Page<string>> => (cursor === undefined ? Promise.resolve({ items: [`a${++n}`], next_cursor: "old" }) : Promise.reject(invalid())));
    const p = new CursorPager(fetch);
    await p.loadMore();
    expect(await p.loadMore()).toEqual({ items: ["a2"], restarted: true, done: false });
  });

  it("surfaces other errors, and an error of the first page, unchanged", async () => {
    const lost = new CursorPager<string>((cursor) => (cursor === undefined ? Promise.resolve({ items: ["a"], next_cursor: "x" }) : Promise.reject(apiError("not_found", 404))));
    await lost.loadMore();
    await expect(lost.loadMore()).rejects.toBeInstanceOf(ApiError);
    expect(lost.items).toEqual(["a"]);
    const fetch = vi.fn((): Promise<Page<string>> => Promise.reject(invalid()));
    await expect(new CursorPager(fetch).loadMore()).rejects.toBeInstanceOf(ApiError);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("shares one request between concurrent calls", async () => {
    const fetch = vi.fn((): Promise<Page<number>> => Promise.resolve({ items: [1], next_cursor: null }));
    const p = new CursorPager(fetch);
    const [a, b] = await Promise.all([p.loadMore(), p.loadMore()]);
    expect(a).toBe(b);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("collectPages reads a bounded listing and says whether it is complete", async () => {
    const fetch = (cursor: string | undefined): Promise<Page<number>> => Promise.resolve({ items: [cursor === undefined ? 1 : 2], next_cursor: "n" });
    expect(await collectPages(fetch, 2)).toEqual({ items: [1, 2], complete: false });
  });
});
