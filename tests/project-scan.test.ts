import { afterEach, expect, test } from "bun:test";
import { chmod, mkdtemp, writeFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { advisoryFindings, scanExitCode, scanProject } from "../src/scan";
import { lockedPackages } from "../src/project/inventory";
const roots: string[] = [];
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "scan-fixture-"));
  roots.push(root);
  return root;
}
afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
  );
});
test("Bun inventory follows resolved identities across aliases, peer variants and local workspaces", async () => {
  const root = await fixture();
  await writeFile(
    join(root, "bun.lock"),
    JSON.stringify({
      lockfileVersion: 1,
      workspaces: { "": {}, "packages/widget": {} },
      packages: {
        aliased: ["real@1.0.0"],
        "nested/real": ["real@1.0.0"],
        scoped: ["@scope/dep@2.0.0"],
        local: ["widget@workspace:packages/widget"],
        other: ["other@git:unresolved"],
      },
    }),
  );
  expect(await lockedPackages(root)).toEqual({
    file: "bun.lock",
    purls: ["pkg:npm/%40scope/dep@2.0.0", "pkg:npm/real@1.0.0"],
    unresolved: 1,
  });
});
test("npm inventory includes nested versions and reports malformed or missing coverage", async () => {
  const root = await fixture(),
    lock = join(root, "package-lock.json");
  await writeFile(
    lock,
    JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": {},
        "node_modules/a": { version: "1.0.0" },
        "node_modules/b/node_modules/a": { version: "2.0.0" },
      },
    }),
  );
  expect((await lockedPackages(root)).purls).toHaveLength(2);
  await writeFile(lock, "{}");
  const incomplete = await scanProject({ root });
  expect(scanExitCode(incomplete)).toBe(2);
});
test("never reads a linked lockfile or calls an unavailable scanner clean", async () => {
  const root = await fixture();
  await symlink(join(root, "elsewhere"), join(root, "bun.lock"));
  expect((await scanProject({ root })).complete).toBe(false);
  await rm(join(root, "bun.lock"));
  await writeFile(
    join(root, "bun.lock"),
    '{"lockfileVersion":1,"workspaces":{"":{}},"packages":{"a":["a@1.0.0"]}}',
  );
  expect(
    scanExitCode(await scanProject({ root, grype: join(root, "missing") })),
  ).toBe(2);
});
test("blocking needs both high or critical severity and an available fix", () => {
  const match = (id: string, severity: string, versions: string[]) => ({
    artifact: { name: "dependency", version: "1.0.0" },
    vulnerability: {
      id,
      severity,
      fix: { state: versions.length ? "fixed" : "not-fixed", versions },
    },
  });
  const report = {
    matches: [
      match("one", "High", ["1.1.0"]),
      match("two", "Critical", []),
      match("three", "Medium", ["1.5.0"]),
      match("one", "High", ["1.1.0"]),
    ],
  };
  const findings = advisoryFindings(report, "bun.lock", "dependencies");
  expect(findings).toHaveLength(3);
  expect(
    findings.filter((i) => i.severity === "severe").map((i) => i.advisory?.id),
  ).toEqual(["one"]);
  expect(() => advisoryFindings({ matches: [{}] }, "image", "image")).toThrow();
});

test("declared dependencies require locked versions, including when a lockfile is empty", async () => {
  const root = await fixture();
  expect((await scanProject({ root })).complete).toBe(true);
  await writeFile(
    join(root, "package.json"),
    JSON.stringify({ dependencies: { example: "^1" } }),
  );
  expect((await scanProject({ root })).complete).toBe(false);
  await writeFile(
    join(root, "bun.lock"),
    JSON.stringify({
      lockfileVersion: 1,
      workspaces: { "": {} },
      packages: {},
    }),
  );
  expect((await scanProject({ root })).complete).toBe(false);
});

test("Bun 1.3's version 2 lockfile is read like version 1; an unknown version says which", async () => {
  const root = await fixture();
  await writeFile(
    join(root, "bun.lock"),
    JSON.stringify({
      lockfileVersion: 2,
      configVersion: 1,
      workspaces: { "": { dependencies: { real: "^1.0.0" } } },
      packages: { real: ["real@1.0.0", "", {}, "sha512-x"] },
    }),
  );
  expect(await lockedPackages(root)).toEqual({
    file: "bun.lock",
    purls: ["pkg:npm/real@1.0.0"],
    unresolved: 0,
  });
  await writeFile(
    join(root, "bun.lock"),
    '{"lockfileVersion":9,"workspaces":{"":{}},"packages":{}}',
  );
  const report = await scanProject({ root, only: "dependencies" });
  expect(report.complete).toBe(false);
  expect(report.checks[0]?.detail).toContain("Unsupported bun.lock version 9");
});

test("an incomplete source scan says which limit stopped it and how much it read", async () => {
  const root = await fixture();
  await writeFile(join(root, "a.ts"), "export const a = 1;\n");
  await writeFile(join(root, "b.ts"), "export const b = 2;\n");

  // Out of time before the first file.
  const timed = await scanProject({
    root,
    only: "source",
    sourceTimeBudgetMs: -1,
  });
  const timedCheck = timed.checks[0];
  expect(timed.complete).toBe(false);
  expect(timedCheck?.stop).toEqual({ budgetMs: -1, reason: "time-budget" });
  expect(timedCheck?.coverage).toMatchObject({
    checkedFiles: 0,
    readableFiles: 2,
  });
  expect(timedCheck?.detail).toContain("time budget after 0 of 2 files");

  // A file over the size limit cannot be read: named, with the reason.
  await writeFile(join(root, "huge.ts"), "x".repeat(33_554_433));
  const partial = await scanProject({ root, only: "source" });
  const partialCheck = partial.checks[0];
  expect(partial.complete).toBe(false);
  expect(partialCheck?.stop).toEqual({
    paths: [{ error: "File exceeds scanner size limit", path: "huge.ts" }],
    reason: "unreadable",
  });
  expect(partialCheck?.detail).toContain(
    "Could not read huge.ts (File exceeds scanner size limit); read 2 of 3 files",
  );
  expect(
    partial.findings.find((finding) => finding.rule === "scan-incomplete")
      ?.summary,
  ).toContain("Could not read huge.ts");

  // Complete: nothing stopped it.
  await rm(join(root, "huge.ts"));
  const whole = await scanProject({ root, only: "source" });
  expect(whole.complete).toBe(true);
  expect(whole.checks[0]?.stop).toBeNull();
  expect(whole.checks[0]?.detail).toBe("Project source");
});

test("more files than the limit stops at the file limit", async () => {
  const root = await fixture();
  await Promise.all(
    Array.from({ length: 8_001 }, (_, index) =>
      writeFile(join(root, `f${index}.txt`), ""),
    ),
  );
  const report = await scanProject({ root, only: "source" });
  expect(report.complete).toBe(false);
  expect(report.checks[0]?.stop).toEqual({
    limit: 8_000,
    reason: "file-limit",
  });
  expect(report.checks[0]?.detail).toContain("limit of 8000 files");
});

test("Grype downloads beside its cache, and a failure says what Grype said", async () => {
  const root = await fixture();
  const cache = join(root, "grype-cache");
  await writeFile(
    join(root, "bun.lock"),
    '{"lockfileVersion":1,"workspaces":{"":{}},"packages":{"a":["a@1.0.0"]}}',
  );
  const grype = join(root, "grype");
  await writeFile(
    grype,
    '#!/bin/sh\necho "downloading to $TMPDIR" >&2\necho "failed to update the vulnerability database: write /tmp/x: no space left on device" >&2\nexit 1\n',
  );
  await chmod(grype, 0o755);
  const previous = process.env.GRYPE_DB_CACHE_DIR;
  process.env.GRYPE_DB_CACHE_DIR = cache;
  try {
    const report = await scanProject({ root, grype, only: "dependencies" });
    const detail = report.checks[0]?.detail ?? "";
    expect(report.complete).toBe(false);
    expect(detail).toContain(`downloading to ${join(cache, "download")}`);
    expect(detail).toContain("no space left on device");
    expect(detail).not.toContain("Command failed");
  } finally {
    if (previous === undefined) delete process.env.GRYPE_DB_CACHE_DIR;
    else process.env.GRYPE_DB_CACHE_DIR = previous;
  }
});

test("the database updates as its own step, once for scans that overlap, and its failure is what a failed scan reports", async () => {
  const root = await fixture();
  await writeFile(
    join(root, "bun.lock"),
    '{"lockfileVersion":1,"workspaces":{"":{}},"packages":{"a":["a@1.0.0"]}}',
  );
  const log = join(root, "calls.log");
  const grype = join(root, "grype");
  const report =
    '{"matches":[],"descriptor":{"version":"0.110.0","db":{"status":{"valid":true,"built":"2026-11-23T06:28:32Z"}}}}';
  await writeFile(
    grype,
    `#!/bin/sh
case "$*" in
  *"db update"*) echo "update $GRYPE_DB_AUTO_UPDATE" >> "${log}"; sleep 1; [ -f "${root}/update-fails" ] && { echo "failed to download the database: connection reset" >&2; exit 1; }; exit 0 ;;
  *) echo "scan $GRYPE_DB_AUTO_UPDATE" >> "${log}"; [ -f "${root}/scan-fails" ] && { echo "the vulnerability database is too old" >&2; exit 1; }; echo '${report}' ;;
esac
`,
  );
  await chmod(grype, 0o755);
  const both = await Promise.all([
    scanProject({ root, grype, only: "dependencies" }),
    scanProject({ root, grype, only: "dependencies" }),
  ]);
  expect(both.map((result) => result.complete)).toEqual([true, true]);
  const calls = (await Bun.file(log).text()).trim().split("\n");
  // One update for both, and the scans never update on their own.
  expect(calls.filter((call) => call.startsWith("update"))).toHaveLength(1);
  expect(calls.filter((call) => call === "scan false")).toHaveLength(2);

  // An update that fails while the installed database still works.
  await writeFile(join(root, "update-fails"), "");
  expect(
    (await scanProject({ root, grype, only: "dependencies" })).complete,
  ).toBe(true);

  // Both fail: the update's error is the cause.
  await writeFile(join(root, "scan-fails"), "");
  const failed = await scanProject({ root, grype, only: "dependencies" });
  expect(failed.complete).toBe(false);
  expect(failed.checks[0]?.detail).toContain(
    "could not update its vulnerability database",
  );
  expect(failed.checks[0]?.detail).toContain("connection reset");

  // A slow update is stopped by its own limit, not the scan's.
  await rm(join(root, "update-fails"));
  await rm(join(root, "scan-fails"));
  const timed = await scanProject({
    root,
    grype,
    only: "dependencies",
    databaseUpdateTimeoutMs: 100,
  });
  expect(timed.complete).toBe(true);
});

test("a scan that may not wait reads a recent database while the update carries on", async () => {
  const root = await fixture();
  await writeFile(
    join(root, "bun.lock"),
    '{"lockfileVersion":1,"workspaces":{"":{}},"packages":{"a":["a@1.0.0"]}}',
  );
  const grype = join(root, "grype");
  const log = join(root, "calls.log");
  const built = join(root, "built");
  const NEW = "2999-01-01T00:00:00Z";
  // The update takes a second, reads its own configuration at the end, and
  // installs a new database. The scan reports whichever is installed.
  await writeFile(
    grype,
    `#!/bin/sh
case "$*" in
  *"db update"*) echo "update" >> "${log}"; sleep 1; cat "$2" > /dev/null || exit 1; [ -f "${root}/update-fails" ] && { echo "connection reset" >&2; exit 1; }; echo "${NEW}" > "${built}"; echo "updated" >> "${log}" ;;
  *) echo "scan" >> "${log}"; [ -f "${built}" ] || { echo "no database" >&2; exit 1; }; echo '{"matches":[],"descriptor":{"version":"0.110.0","db":{"status":{"valid":true,"built":"'"$(cat "${built}")"'"}}}}' ;;
esac
`,
  );
  await chmod(grype, 0o755);
  const run = async () => {
    await rm(log, { force: true });
    const report = await scanProject({
      root,
      grype,
      only: "dependencies",
      databaseUpdateWaitMs: 50,
    });

    return {
      calls: (await Bun.file(log).text()).trim().split("\n"),
      check: report.checks[0],
    };
  };
  const daysAgo = (days: number) =>
    new Date(Date.now() - days * 24 * 60 * 60_000).toISOString();

  // Built yesterday: read at once. The update still ends, for the next scan.
  const yesterday = daysAgo(1);
  await writeFile(built, yesterday);
  const recent = await run();
  expect(recent.check).toMatchObject({
    complete: true,
    databaseBuilt: yesterday,
  });
  expect(recent.calls).toEqual(["update", "scan"]);
  await Bun.sleep(1_500);
  expect((await Bun.file(built).text()).trim()).toBe(NEW);

  // Three days old, or not there at all: the scan waits for the new one.
  await writeFile(built, daysAgo(3));
  const waited = ["update", "scan", "updated", "scan"];
  const old = await run();
  expect(old.check).toMatchObject({ complete: true, databaseBuilt: NEW });
  expect(old.calls).toEqual(waited);
  await rm(built);
  const missing = await run();
  expect(missing.check).toMatchObject({ complete: true, databaseBuilt: NEW });
  expect(missing.calls).toEqual(waited);

  // Nothing installed and the update fails: the scan did not happen.
  await rm(built);
  await writeFile(join(root, "update-fails"), "");
  const failed = await run();
  expect(failed.check?.complete).toBe(false);
  expect(failed.check?.detail).toContain("connection reset");
});

test("a text file of several MB (a generated index, an SVG with an embedded image) is read, not left out", async () => {
  const root = await fixture();
  await writeFile(
    join(root, "searchIndex.json"),
    JSON.stringify({ entries: "x".repeat(5_000_000) }),
  );
  const report = await scanProject({ root, only: "source" });
  expect(report.complete).toBe(true);
  expect(report.checks[0]?.checked).toBe(1);
});
