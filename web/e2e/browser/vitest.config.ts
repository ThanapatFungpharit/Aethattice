import { defineConfig } from "vitest/config";

// Browser suite (scripts/e2e.sh --browser): the tests run in Node and drive one real Firefox. They tell one story in
// order, so the first failure ends the run. Not part of `npm test` or scripts/ci.sh.
export default defineConfig({
  test: {
    root: import.meta.dirname,
    environment: "node",
    include: ["**/*.browser.test.ts"],
    fileParallelism: false,
    bail: 1,
    testTimeout: 180_000,
    hookTimeout: 120_000,
  },
});
