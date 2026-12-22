import {
  recordVulnerabilityFailure,
  recordVulnerabilityProblem,
  recordVulnerabilitySuccess,
} from "./healthLog";
export type FeedDescriptor = {
  id: string;
  name: string;
  url: string;
};

export type FeedCursor = {
  etag: string | null;
  lastModified: string | null;
  token: string | null;
};

export type FeedRecord<T> = {
  id: string;
  modifiedAt: string;
  value: T;
};

export type FeedSnapshot<T> = {
  cursor: FeedCursor;
  feed: FeedDescriptor;
  fetchedAt: string;
  records: FeedRecord<T>[];
  revision: string | null;
};

export type FeedFetchRequest = {
  cursor: FeedCursor | null;
  signal?: AbortSignal;
};

export type FeedFetchResult<T> =
  | { status: "not_modified" }
  | {
      cursor: FeedCursor;
      deletedIds?: string[];
      fetchedAt: string;
      records: FeedRecord<T>[];
      replaceAll: boolean;
      revision: string | null;
      status: "updated";
    };

export type FeedAdapter<T> = {
  descriptor: FeedDescriptor;
  fetch: (request: FeedFetchRequest) => Promise<FeedFetchResult<T>>;
};

export type FeedSnapshotStore<T> = {
  load: (feedId: string) => Promise<FeedSnapshot<T> | null>;
  save: (snapshot: FeedSnapshot<T>) => Promise<void>;
};

export type FeedSyncResult<T> = {
  error: string | null;
  snapshot: FeedSnapshot<T> | null;
  status: "failed" | "not_modified" | "stale" | "updated";
};

export type FeedSyncRun = {
  completedAt: string;
  error: string | null;
  feedId: string;
  id: string;
  records: number;
  revision: string | null;
  startedAt: string;
  status: FeedSyncResult<unknown>["status"];
};

export type FeedSyncRunFilter = {
  feedId?: string;
  limit?: number;
  status?: FeedSyncRun["status"];
};

export type FeedSyncRunStore = {
  append: (run: FeedSyncRun) => Promise<void>;
  list: (filter?: FeedSyncRunFilter) => Promise<FeedSyncRun[]>;
};

const requiredText = (label: string, value: string) => {
  const normalized = value.trim();
  if (normalized.length === 0) throw new Error(`${label} is required`);
  return normalized;
};

export const normalizeFeedDescriptor = (
  descriptor: FeedDescriptor,
): FeedDescriptor => {
  const id = requiredText("Feed id", descriptor.id);
  const name = requiredText("Feed name", descriptor.name);
  let url: URL;
  try {
    url = new URL(descriptor.url);
  } catch {
    throw new Error("Feed URL must be valid");
  }
  if (url.protocol !== "https:") throw new Error("Feed URL must use HTTPS");
  return { id, name, url: url.toString() };
};

export const emptyFeedCursor = (): FeedCursor => ({
  etag: null,
  lastModified: null,
  token: null,
});

export const mergeFeedRecords = <T>(input: {
  current: readonly FeedRecord<T>[];
  deletedIds?: readonly string[];
  incoming: readonly FeedRecord<T>[];
  replaceAll: boolean;
}) => {
  const normalizeRecord = (record: FeedRecord<T>) => {
    const id = requiredText("Feed record id", record.id);
    const modifiedAt = requiredText(
      "Feed record modifiedAt",
      record.modifiedAt,
    );
    if (!Number.isFinite(Date.parse(modifiedAt)))
      throw new Error("Feed record modifiedAt must be a valid timestamp");
    return { ...record, id, modifiedAt };
  };
  const records = new Map<string, FeedRecord<T>>();
  if (!input.replaceAll)
    for (const record of input.current) {
      const normalized = normalizeRecord(record);
      records.set(normalized.id, normalized);
    }
  for (const id of input.deletedIds ?? [])
    records.delete(requiredText("Deleted feed record id", id));
  for (const record of input.incoming) {
    const normalized = normalizeRecord(record);
    const existing = records.get(normalized.id);
    if (
      !existing ||
      Date.parse(existing.modifiedAt) <= Date.parse(normalized.modifiedAt)
    )
      records.set(normalized.id, normalized);
  }
  return [...records.values()].sort((left, right) =>
    left.id.localeCompare(right.id),
  );
};

export const isFeedFresh = (input: {
  maxAgeMs: number;
  now?: number;
  snapshot: FeedSnapshot<unknown>;
}) => {
  if (!Number.isFinite(input.maxAgeMs) || input.maxAgeMs < 0)
    throw new Error("Feed maxAgeMs must be a non-negative finite number");
  const fetchedAt = Date.parse(input.snapshot.fetchedAt);
  if (!Number.isFinite(fetchedAt)) return false;
  return (input.now ?? Date.now()) - fetchedAt <= input.maxAgeMs;
};

/** How long a feed adapter may take to answer before the sync stops
 *  waiting (10 minutes). A full OSV or NVD download fits well inside it. */
export const DEFAULT_FEED_TIMEOUT_MS = 10 * 60_000;

/** How long a snapshot store or sync history call may take before the sync
 *  stops waiting (1 minute). */
export const DEFAULT_FEED_STORE_TIMEOUT_MS = 60_000;

class FeedStoreError extends Error {}

/* Stop waiting when the signal fires, even for an adapter that ignores it:
 * a hung fetch used to hold the sync, and everything after it, forever. */
const untilAborted = <Value>(work: Promise<Value>, signal: AbortSignal) =>
  new Promise<Value>((resolve, reject) => {
    const stop = () =>
      reject(
        signal.reason instanceof Error
          ? signal.reason
          : new Error("Feed fetch was aborted"),
      );
    if (signal.aborted) return stop();
    signal.addEventListener("abort", stop, { once: true });
    work
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", stop));
  });

/* A store call that never answers used to hold the sync forever, with
 * nothing recorded; it now fails as a timeout. */
const bounded = <Value>(
  work: () => Promise<Value> | Value,
  timeoutMs: number,
) => untilAborted(Promise.resolve().then(work), AbortSignal.timeout(timeoutMs));

export const syncFeed = async <T>(input: {
  adapter: FeedAdapter<T>;
  maxStaleMs: number;
  now?: number;
  signal?: AbortSignal;
  store: FeedSnapshotStore<T>;
  /** How long the adapter may take to answer. Default
   *  `DEFAULT_FEED_TIMEOUT_MS`. */
  timeoutMs?: number;
  /** How long each snapshot store call may take. Default
   *  `DEFAULT_FEED_STORE_TIMEOUT_MS`. */
  storeTimeoutMs?: number;
}): Promise<FeedSyncResult<T>> => {
  const descriptor = normalizeFeedDescriptor(input.adapter.descriptor);
  const storeTimeoutMs = input.storeTimeoutMs ?? DEFAULT_FEED_STORE_TIMEOUT_MS;
  let previous: FeedSnapshot<T> | null;
  try {
    previous = await bounded(
      () => input.store.load(descriptor.id),
      storeTimeoutMs,
    );
  } catch (error) {
    recordVulnerabilityFailure("store", descriptor.id, error);
    throw error;
  }
  recordVulnerabilitySuccess("store", descriptor.id);
  const save = async (snapshot: FeedSnapshot<T>) => {
    try {
      await bounded(() => input.store.save(snapshot), storeTimeoutMs);
    } catch (error) {
      recordVulnerabilityFailure("store", descriptor.id, error);
      throw new FeedStoreError(
        `Saving the feed snapshot failed: ${error instanceof Error ? error.message : "unknown error"}`,
      );
    }
  };
  const deadline = AbortSignal.timeout(
    input.timeoutMs ?? DEFAULT_FEED_TIMEOUT_MS,
  );
  const signal = input.signal
    ? AbortSignal.any([input.signal, deadline])
    : deadline;
  try {
    let fetched: Awaited<ReturnType<FeedAdapter<T>["fetch"]>>;
    try {
      fetched = await untilAborted(
        input.adapter.fetch({ cursor: previous?.cursor ?? null, signal }),
        signal,
      );
    } catch (error) {
      if (deadline.aborted)
        recordVulnerabilityProblem("feeds", descriptor.id, "timeout");
      else if (!input.signal?.aborted)
        recordVulnerabilityFailure("feeds", descriptor.id, error);
      throw error;
    }
    if (
      fetched.status !== "not_modified" &&
      !Number.isFinite(Date.parse(fetched.fetchedAt))
    ) {
      recordVulnerabilityProblem("feeds", descriptor.id, "schema");
      throw new Error("Feed returned an invalid fetchedAt");
    }
    recordVulnerabilitySuccess("feeds", descriptor.id);
    if (fetched.status === "not_modified") {
      if (previous === null)
        return {
          error: "Feed returned not_modified without a cached snapshot",
          snapshot: null,
          status: "failed",
        };
      // The source confirmed the cached snapshot is current, so it is as
      // fresh as a fetch made now. Keeping the old fetchedAt made a feed that
      // simply had not changed (CISA KEV can go days without a release) look
      // stale, and everything gated on freshness stopped.
      const confirmed: FeedSnapshot<T> = {
        ...previous,
        fetchedAt: new Date(input.now ?? Date.now()).toISOString(),
      };
      await save(confirmed);
      return { error: null, snapshot: confirmed, status: "not_modified" };
    }
    const snapshot: FeedSnapshot<T> = {
      cursor: fetched.cursor,
      feed: descriptor,
      fetchedAt: fetched.fetchedAt,
      records: mergeFeedRecords({
        current: previous?.records ?? [],
        deletedIds: fetched.deletedIds,
        incoming: fetched.records,
        replaceAll: fetched.replaceAll,
      }),
      revision: fetched.revision,
    };
    await save(snapshot);
    return { error: null, snapshot, status: "updated" };
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Unknown feed error";
    if (previous === null)
      return { error: message, snapshot: null, status: "failed" };
    return {
      error: message,
      snapshot: previous,
      status: isFeedFresh({
        maxAgeMs: input.maxStaleMs,
        now: input.now,
        snapshot: previous,
      })
        ? "failed"
        : "stale",
    };
  }
};

export const syncFeedRecorded = async <T>(input: {
  adapter: FeedAdapter<T>;
  clock?: () => Date;
  history: FeedSyncRunStore;
  maxStaleMs: number;
  now?: number;
  runId?: string;
  signal?: AbortSignal;
  store: FeedSnapshotStore<T>;
  timeoutMs?: number;
  /** How long each snapshot store and history call may take. Default
   *  `DEFAULT_FEED_STORE_TIMEOUT_MS`. */
  storeTimeoutMs?: number;
}) => {
  const clock = input.clock ?? (() => new Date());
  const startedAt = clock().toISOString();
  const result = await syncFeed({
    adapter: input.adapter,
    maxStaleMs: input.maxStaleMs,
    ...(input.now === undefined ? {} : { now: input.now }),
    ...(input.signal ? { signal: input.signal } : {}),
    store: input.store,
    ...(input.timeoutMs === undefined ? {} : { timeoutMs: input.timeoutMs }),
    ...(input.storeTimeoutMs === undefined
      ? {}
      : { storeTimeoutMs: input.storeTimeoutMs }),
  });
  const run: FeedSyncRun = {
    completedAt: clock().toISOString(),
    error: result.error,
    feedId: normalizeFeedDescriptor(input.adapter.descriptor).id,
    id: input.runId ?? crypto.randomUUID(),
    records: result.snapshot?.records.length ?? 0,
    revision: result.snapshot?.revision ?? null,
    startedAt,
    status: result.status,
  };
  try {
    await bounded(
      () => input.history.append(run),
      input.storeTimeoutMs ?? DEFAULT_FEED_STORE_TIMEOUT_MS,
    );
  } catch (error) {
    recordVulnerabilityFailure("history", run.feedId, error);
    throw error;
  }
  recordVulnerabilitySuccess("history", run.feedId);
  return { result, run };
};

export const createMemoryFeedStore = <T>(
  initial: readonly FeedSnapshot<T>[] = [],
): FeedSnapshotStore<T> => {
  const snapshots = new Map(
    initial.map((snapshot) => [snapshot.feed.id, structuredClone(snapshot)]),
  );
  return {
    load: async (feedId) => {
      const snapshot = snapshots.get(feedId);
      return snapshot ? structuredClone(snapshot) : null;
    },
    save: async (snapshot) => {
      snapshots.set(snapshot.feed.id, structuredClone(snapshot));
    },
  };
};
