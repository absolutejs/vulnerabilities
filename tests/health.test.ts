import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createMemoryFeedStore,
  emptyFeedCursor,
  normalizeFeedDescriptor,
  syncFeed,
  syncFeedRecorded,
  type FeedAdapter,
  type FeedSnapshot,
  type FeedSnapshotStore,
} from "../src";
import {
  clearVulnerabilityHealthLog,
  createVulnerabilityHealthChecks,
  vulnerabilityHealthEvents,
  type VulnerabilityHealthCheckName,
  type VulnerabilityHealthOptions,
} from "../src/health";
import { collectDebianHostInventory } from "../src/host";
import { scanProject } from "../src/scan";

beforeEach(() => clearVulnerabilityHealthLog());
afterEach(() => clearVulnerabilityHealthLog());

const run = async (
  name: VulnerabilityHealthCheckName,
  options: VulnerabilityHealthOptions = {},
) => {
  const check = createVulnerabilityHealthChecks({
    graceMs: 0,
    ...options,
  }).find((entry) => entry.name === name);
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

type Fixture = { value: string };
const descriptor = {
  id: "fixture",
  name: "Fixture feed",
  url: "https://security.example/feed",
};
const snapshot = (fetchedAt: string): FeedSnapshot<Fixture> => ({
  cursor: emptyFeedCursor(),
  feed: normalizeFeedDescriptor(descriptor),
  fetchedAt,
  records: [],
  revision: "1",
});
const updated = (
  fetchedAt = new Date().toISOString(),
): FeedAdapter<Fixture> => ({
  descriptor,
  fetch: async () => ({
    cursor: emptyFeedCursor(),
    fetchedAt,
    records: [],
    replaceAll: true,
    revision: "2",
    status: "updated",
  }),
});

describe("vulnerability health", () => {
  test("names its checks; freshness only when given feeds", () => {
    expect(
      createVulnerabilityHealthChecks().map((check) => check.name),
    ).toEqual([
      "vulnerability_feeds",
      "vulnerability_feed_store",
      "vulnerability_feed_history",
      "vulnerability_scanner",
      "vulnerability_database",
      "vulnerability_worker",
    ]);
  });

  test("a feed adapter that never answers times out instead of hanging", async () => {
    const hung: FeedAdapter<Fixture> = {
      descriptor,
      fetch: () => new Promise(() => {}),
    };
    const store = createMemoryFeedStore<Fixture>();
    for (let index = 0; index < 3; index += 1) {
      const result = await syncFeed({
        adapter: hung,
        maxStaleMs: 60_000,
        store,
        timeoutMs: 5,
      });
      expect(result.status).toBe("failed");
    }
    expect(await run("vulnerability_feeds")).toMatchObject({
      message: expect.stringContaining("doesn't answer in time"),
      observed: { failing: ["fixture"] },
      status: "fail",
    });
  });

  test("a snapshot store or history that never answers times out instead of hanging", async () => {
    const adapter: FeedAdapter<Fixture> = {
      descriptor,
      fetch: async () => ({
        cursor: emptyFeedCursor(),
        fetchedAt: new Date().toISOString(),
        records: [],
        replaceAll: true,
        revision: "1",
        status: "updated",
      }),
    };
    const hungStore: FeedSnapshotStore<Fixture> = {
      load: () => new Promise(() => {}),
      save: async () => {},
    };
    for (let index = 0; index < 3; index += 1)
      await expect(
        syncFeed({
          adapter,
          maxStaleMs: 60_000,
          store: hungStore,
          storeTimeoutMs: 5,
        }),
      ).rejects.toThrow();
    expect(await run("vulnerability_feed_store")).toMatchObject({
      message: expect.stringContaining("doesn't answer in time"),
      status: "fail",
    });
    await expect(
      syncFeedRecorded({
        adapter,
        history: { append: () => new Promise(() => {}), list: async () => [] },
        maxStaleMs: 60_000,
        store: createMemoryFeedStore<Fixture>(),
        storeTimeoutMs: 5,
      }),
    ).rejects.toThrow();
    expect(
      vulnerabilityHealthEvents("history").map((event) => event.kind),
    ).toEqual(["timeout"]);
  });

  test("a failing snapshot store is the store's failure, not the feed's", async () => {
    const memory = createMemoryFeedStore<Fixture>();
    const store: FeedSnapshotStore<Fixture> = {
      load: memory.load,
      save: async () => {
        throw new Error("connect ECONNREFUSED 127.0.0.1:5432");
      },
    };
    for (let index = 0; index < 3; index += 1) {
      const result = await syncFeed({
        adapter: updated(),
        maxStaleMs: 60_000,
        store,
      });
      expect(result).toMatchObject({
        error: expect.stringContaining("Saving the feed snapshot failed"),
        status: "failed",
      });
    }
    expect((await run("vulnerability_feeds")).status).toBe("pass");
    expect((await run("vulnerability_feed_store")).status).toBe("fail");
  });

  test("an invalid fetchedAt fails the sync instead of going stale forever", async () => {
    const store = createMemoryFeedStore<Fixture>();
    const result = await syncFeed({
      adapter: updated("not a date"),
      maxStaleMs: 60_000,
      store,
    });
    expect(result).toMatchObject({
      error: "Feed returned an invalid fetchedAt",
      status: "failed",
    });
    expect(await store.load("fixture")).toBeNull();
  });

  test("a failing sync history is recorded", async () => {
    const store = createMemoryFeedStore<Fixture>();
    const history = {
      append: async () => {
        throw new Error("connect ECONNREFUSED 127.0.0.1:5432");
      },
      list: async () => [],
    };
    for (let index = 0; index < 3; index += 1)
      await syncFeedRecorded({
        adapter: updated(),
        history,
        maxStaleMs: 60_000,
        store,
      }).catch(() => undefined);
    expect((await run("vulnerability_feed_history")).status).toBe("fail");
  });

  test("freshness fails a missing or old snapshot and passes a fresh one", async () => {
    const now = Date.parse("2026-12-21T12:00:00Z");
    const store = createMemoryFeedStore<Fixture>([
      snapshot("2026-12-21T11:00:00Z"),
    ]);
    const freshness = { feeds: { fixture: 2 * 3_600_000 }, store };
    expect(
      await run("vulnerability_feed_freshness", { freshness, now: () => now }),
    ).toMatchObject({ status: "pass" });
    expect(
      await run("vulnerability_feed_freshness", {
        freshness: { ...freshness, feeds: { fixture: 1_000 } },
        now: () => now,
      }),
    ).toMatchObject({ observed: { stale: ["fixture"] }, status: "fail" });
    expect(
      await run("vulnerability_feed_freshness", {
        freshness: { ...freshness, feeds: { osv: 1_000 } },
        now: () => now,
      }),
    ).toMatchObject({ observed: { missing: ["osv"] }, status: "fail" });
  });

  test("a scanner that can't run is recorded", async () => {
    const root = await mkdtemp(join(tmpdir(), "health-scan-"));
    try {
      await writeFile(
        join(root, "bun.lock"),
        '{"lockfileVersion":1,"workspaces":{"":{}},"packages":{"a":["a@1.0.0"]}}',
      );
      for (let index = 0; index < 3; index += 1)
        await scanProject({
          grype: join(root, "missing"),
          offline: true,
          root,
        });
      expect((await run("vulnerability_scanner")).status).toBe("fail");
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  test("a hung host command times out the inventory", async () => {
    await expect(
      collectDebianHostInventory(
        { exec: () => new Promise(() => {}) },
        { commandTimeoutMs: 5 },
      ),
    ).rejects.toThrow("Host command timed out");
  });
});
