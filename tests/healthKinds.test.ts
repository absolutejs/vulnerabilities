import { afterEach, describe, expect, test } from "bun:test";
import {
  clearVulnerabilityHealthLog,
  createVulnerabilityHealthChecks,
  recordVulnerabilityFailure,
  VULNERABILITY_FAILURE,
  vulnerabilityFailure,
  vulnerabilityFailureKind,
  vulnerabilityHealthEvents,
  watchVulnerabilityCalls,
} from "../src/health";

afterEach(() => clearVulnerabilityHealthLog());

const coded = (message: string, fields: Record<string, unknown>) =>
  Object.assign(new Error(message), fields);

describe("vulnerabilityFailureKind", () => {
  test("a hinted error says its own kind, through a wrapper", () => {
    const hinted = vulnerabilityFailure("invalid", "OSV misaligned results");
    expect(Reflect.get(hinted, VULNERABILITY_FAILURE)).toBe("invalid");
    expect(
      vulnerabilityFailureKind(new Error("sync failed", { cause: hinted })),
    ).toBe("invalid");
    expect(
      vulnerabilityFailureKind(
        vulnerabilityFailure("down", "feed failed", { status: 503 }),
      ),
    ).toBe("down");
  });

  test("an AggregateError is read through the errors it holds", () => {
    const refused = coded("connect ECONNREFUSED 10.0.0.1:443", {
      code: "ECONNREFUSED",
    });
    expect(
      vulnerabilityFailureKind(new AggregateError([new Error("x"), refused])),
    ).toBe("down");
  });

  test("system codes: full, read-only and refused disks, missing programs", () => {
    expect(vulnerabilityFailureKind(coded("write", { code: "ENOSPC" }))).toBe(
      "full",
    );
    expect(vulnerabilityFailureKind(coded("write", { code: "EROFS" }))).toBe(
      "readonly",
    );
    expect(vulnerabilityFailureKind(coded("open", { code: "EACCES" }))).toBe(
      "permission",
    );
    expect(
      vulnerabilityFailureKind(
        coded("spawn grype ENOENT", { code: "ENOENT", syscall: "spawn grype" }),
      ),
    ).toBe("configuration");
    // A missing input file is not a missing program.
    expect(
      vulnerabilityFailureKind(
        coded("ENOENT: no such file", { code: "ENOENT", syscall: "open" }),
      ),
    ).toBe("error");
  });

  test("a status decides before the words in the message", () => {
    const http = (status: number) =>
      vulnerabilityFailureKind(
        coded(`CISA KEV fetch failed with HTTP ${status}`, { status }),
      );
    expect(http(429)).toBe("busy");
    expect(http(403)).toBe("credentials");
    expect(http(404)).toBe("rejected");
    expect(http(503)).toBe("down");
    // Without a status, the words still decide.
    expect(vulnerabilityFailureKind(new TypeError("fetch failed"))).toBe(
      "down",
    );
  });

  test("a child process killed by its timeout reads as a timeout", () => {
    expect(
      vulnerabilityFailureKind(
        coded("Command failed: grype", { killed: true, signal: "SIGTERM" }),
      ),
    ).toBe("timeout");
  });

  test("Grype's stderr words, carried in the message", () => {
    const failed = (stderr: string) =>
      vulnerabilityFailureKind(
        coded(`Command failed: grype db update\n${stderr}`, { code: 1 }),
      );
    expect(failed("dial tcp: lookup grype.anchore.io: no such host")).toBe(
      "down",
    );
    expect(failed("dial tcp 1.2.3.4:443: connect: connection refused")).toBe(
      "down",
    );
    expect(failed("context deadline exceeded")).toBe("timeout");
    expect(failed("write /cache/db: no space left on device")).toBe("full");
  });
});

test("a missing scanner fails the scanner check at once", async () => {
  recordVulnerabilityFailure(
    "scanner",
    "dependencies",
    coded("spawn grype ENOENT", { code: "ENOENT", syscall: "spawn grype" }),
  );
  expect(vulnerabilityHealthEvents("scanner").at(-1)?.kind).toBe(
    "configuration",
  );
  const check = createVulnerabilityHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === "vulnerability_scanner",
  );
  const result = await check?.check();
  expect(result?.status).toBe("fail");
  expect(result?.message).toContain("missing or set up wrong");
});

test("worker stores are judged by vulnerability_worker", async () => {
  const leases = watchVulnerabilityCalls(
    "worker",
    {
      acquire: async () => {
        throw Object.assign(new Error("permission denied for table"), {
          code: "42501",
        });
      },
    },
    { prefix: "leases." },
  );
  for (let attempt = 0; attempt < 3; attempt += 1)
    await expect(leases.acquire()).rejects.toThrow();
  const check = createVulnerabilityHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === "vulnerability_worker",
  );
  const result = await check?.check();
  expect(result?.status).toBe("fail");
  expect(result?.observed?.failing).toEqual(["leases.acquire"]);
});
