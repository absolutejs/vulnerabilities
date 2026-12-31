import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { normalizeVulnerabilitySeverity } from "./index";
import { lockedPackages } from "./project/inventory";
import { fingerprintOf } from "./project/publishSecurityChecks";
import {
  countFindings,
  describeSourceStop,
  scanProjectDirectory,
} from "./project/publishSecurityScan";
import type {
  PublishSecurityFinding,
  SourceScanCoverage,
  SourceScanStop,
} from "./project/types";
import {
  recordVulnerabilityFailure,
  recordVulnerabilityProblem,
  recordVulnerabilitySuccess,
} from "./healthLog";

export * from "./project/types";
export * from "./project/publishSecurityChecks";
export * from "./project/publishSecurityScan";

const execute = promisify(execFile);

const CAUSE_LENGTH = 240;

const STDERR_LINES = 3;

/* What actually went wrong. A command that failed says so on stderr, and
 * its message is only the command line, so stderr's last lines come first;
 * a command that ran out of time says that. Otherwise the error's first
 * line. */
const causeOf = (error: unknown) => {
  if (!(error instanceof Error)) return "";
  const failed = error as Error & {
    killed?: boolean;
    signal?: string | null;
    stderr?: unknown;
  };
  const stderr =
    typeof failed.stderr === "string"
      ? failed.stderr
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean)
          .slice(-STDERR_LINES)
          .join(" ")
      : "";
  if (stderr) return stderr;
  if (failed.killed && failed.signal)
    return `stopped by ${failed.signal} (it ran out of time)`;

  return error.message.split("\n")[0]?.trim() ?? "";
};

/* The advice for the step that failed, and what actually went wrong. */
const withCause = (detail: string, error: unknown) => {
  const cause = causeOf(error).slice(0, CAUSE_LENGTH);

  return cause ? `${detail} (${cause})` : detail;
};

/* Grype stages its whole database archive (about 200 MB) in the temporary
 * directory before unpacking it into its cache. Hosts often keep /tmp in
 * memory and small, where that fails partway with no space left, so the
 * download goes beside the database it becomes: same disk, already sized
 * for it. Null when that directory cannot be made; Grype then uses the
 * default. */
const grypeTemporaryDirectory = async () => {
  const cache =
    process.env.GRYPE_DB_CACHE_DIR ||
    join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "grype");
  const directory = join(cache, "download");

  return mkdir(directory, { mode: 0o700, recursive: true }).then(
    () => directory,
    () => null,
  );
};
export type ScanCheck = {
  name: "source" | "dependencies" | "image";
  complete: boolean;
  checked: number;
  /** What was checked, or, when incomplete, why it stopped and how far it
   *  got, in a sentence a person can act on. */
  detail: string;
  /** Source only: the limit it stopped at, and what it covered. */
  coverage?: SourceScanCoverage;
  stop?: SourceScanStop | null;
  databaseBuilt?: string;
  scannerVersion?: string;
};
export type ProjectSecurityReport = {
  schemaVersion: 1;
  complete: boolean;
  checks: ScanCheck[];
  findings: PublishSecurityFinding[];
  counts: ReturnType<typeof countFindings>;
  checkedFiles: number;
};
export type ScanOptions = {
  root: string;
  committed?: boolean;
  trackedFiles?: ReadonlySet<string>;
  sourceTimeBudgetMs?: number;
  only?: "source" | "dependencies" | "image";
  image?: string;
  offline?: boolean;
  grype?: string;
  /** How long Grype may take to download and install a new vulnerability
   *  database before scanning (default 15 minutes). The scan itself keeps
   *  its own, shorter limit. */
  databaseUpdateTimeoutMs?: number;
  /** How long a scan waits for that update before it reads the database
   *  already installed; the update carries on for the next scan. Without
   *  it a scan always waits. An installed database that is missing or more
   *  than two days old is never read this way: the scan waits then too. */
  databaseUpdateWaitMs?: number;
};

const SCAN_TIMEOUT_MS = 180_000;
const DATABASE_UPDATE_TIMEOUT_MS = 15 * 60_000;

/* Updating the database is its own step: a new one is about 200 MB to
 * download and several GB to unpack, which can take minutes on a busy host.
 * Inside the scan it shared the scan's 3 minutes, and each scan was stopped
 * partway through the download, so the database never got updated. One
 * update at a time per Grype and cache: scans that arrive meanwhile wait
 * for it instead of starting their own. */
const databaseUpdates = new Map<string, Promise<void>>();

/* A new database comes out about daily, so one this old has missed at least
 * one: new advisories matter more than the wait. */
const RECENT_DATABASE_MS = 2 * 24 * 60 * 60_000;

/* The update keeps its own configuration file: it can outlive the scan that
 * started it, and that scan's directory. */
const runDatabaseUpdate = async (
  grype: string,
  env: NodeJS.ProcessEnv,
  timeout: number,
) => {
  const directory = await mkdtemp(join(tmpdir(), "absolute-scan-update-"));
  try {
    const config = join(directory, "scanner.yaml");
    await writeFile(config, "{}\n", { mode: 0o600 });
    await execute(grype, ["--config", config, "-q", "db", "update"], {
      env,
      timeout,
    });
  } finally {
    await rm(directory, { recursive: true, force: true }).catch(
      () => undefined,
    );
  }
};

const updateDatabase = (
  grype: string,
  env: NodeJS.ProcessEnv,
  timeout: number,
) => {
  const key = `${grype}\0${env.GRYPE_DB_CACHE_DIR ?? ""}`;
  const running = databaseUpdates.get(key);
  if (running) return running;
  const update = runDatabaseUpdate(grype, env, timeout).finally(() =>
    databaseUpdates.delete(key),
  );
  databaseUpdates.set(key, update);

  return update;
};
/* Whether the work ended within the wait. Without a wait, once it ends. */
const endsWithin = async (work: Promise<unknown>, waitMs?: number) => {
  if (waitMs === undefined) return work.then(() => true);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const waited = new Promise<false>((resolve) => {
    timer = setTimeout(() => resolve(false), waitMs);
  });

  return Promise.race([work.then(() => true), waited]).finally(() =>
    clearTimeout(timer),
  );
};
const object = (v: unknown): Record<string, unknown> => {
  if (!v || typeof v !== "object" || Array.isArray(v))
    throw new Error("Malformed scanner output");
  return Object.fromEntries(Object.entries(v));
};
/* The database a Grype report was made with, or undefined when the report
 * does not vouch for it. */
const reportDatabase = (descriptor: Record<string, unknown>) => {
  const db = object(descriptor.db);
  const status =
    db.status && typeof db.status === "object" ? object(db.status) : db;

  return status.valid === true && typeof status.built === "string"
    ? status.built
    : undefined;
};
const usesRecentDatabase = (output: string) => {
  const built = reportDatabase(object(object(JSON.parse(output)).descriptor));

  return (
    built !== undefined && Date.now() - Date.parse(built) <= RECENT_DATABASE_MS
  );
};
const required = (v: unknown) => {
  if (typeof v !== "string" || !v.trim())
    throw new Error("Malformed scanner output");
  return v;
};

export function advisoryFindings(
  report: unknown,
  file: string,
  scope: "dependencies" | "image",
) {
  const data = object(report);
  if (!Array.isArray(data.matches)) throw new Error("Malformed scanner output");
  const unique = new Map<string, PublishSecurityFinding>();
  for (const row of data.matches) {
    const match = object(row),
      vuln = object(match.vulnerability),
      pkg = object(match.artifact);
    const id = required(vuln.id),
      name = required(pkg.name),
      version = required(pkg.version);
    const severity = normalizeVulnerabilitySeverity(required(vuln.severity));
    const fix = object(vuln.fix);
    if (
      !Array.isArray(fix.versions) ||
      !fix.versions.every((v) => typeof v === "string")
    )
      throw new Error("Malformed advisory fix versions");
    const fixedVersions = fix.versions.filter((v) => v.trim().length > 0);
    const fixable = fix.state === "fixed" && fixedVersions.length > 0;
    const blocks = fixable && (severity === "critical" || severity === "high");
    const rule = scope === "image" ? "image-advisory" : "dependency-advisory";
    const fingerprint = fingerprintOf(
      rule,
      file,
      [id, pkg.purl ?? name, version].join("|"),
    );
    unique.set(fingerprint, {
      file,
      line: null,
      rule,
      fingerprint,
      excerpt: null,
      severity: blocks ? "severe" : "info",
      title: `${name} ${version} · ${id}`,
      summary: `${severity} severity advisory in ${scope === "image" ? "the image" : "the dependency lockfile"}.`,
      fix: fixable
        ? `Upgrade to a compatible patched release. Reported fixes: ${fixedVersions.join(", ")}.`
        : "Monitor this advisory and review mitigations; the scanner reports no available fixed version.",
      advisory: {
        id,
        package: name,
        installedVersion: version,
        fixedVersions,
        severity,
        fixable,
      },
    });
  }
  return [...unique.values()].sort((a, b) =>
    a.fingerprint.localeCompare(b.fingerprint),
  );
}

async function scanAdvisories(
  options: ScanOptions,
  scope: "dependencies" | "image",
  checks: ScanCheck[],
  findings: PublishSecurityFinding[],
) {
  let directory: string | undefined;
  let file = scope === "image" ? "image" : "lockfile";
  let checked = 0;
  let detail = "Install Grype and run grype db update, then retry.";
  /* Once Grype has answered, a failure is its report's fault. */
  let reported = false;
  try {
    directory = await mkdtemp(join(tmpdir(), "absolute-scan-"));
    let target: string;
    let unresolved = 0;
    if (scope === "dependencies") {
      detail =
        "Cannot read a supported dependency lockfile. Use a Bun text lockfile or npm v2/v3 lockfile.";
      const inventory = await lockedPackages(options.root);
      file = inventory.file;
      unresolved = inventory.unresolved;
      checked = inventory.purls.length;
      if (!checked && !unresolved) {
        checks.push({
          name: scope,
          checked: 0,
          complete: true,
          detail: "No registry packages in " + file,
        });
        return;
      }
      target = "purl:" + join(directory, "packages");
      await writeFile(
        join(directory, "packages"),
        inventory.purls.join("\n") + "\n",
        { mode: 0o600 },
      );
    } else {
      detail = "Supply a registry image reference with a tag or digest.";
      if (
        !options.image ||
        !/^[a-z0-9][a-zA-Z0-9._:/@-]+$/.test(options.image) ||
        options.image.includes("://")
      )
        throw new Error();
      if (options.offline) throw new Error();
      file = options.image;
      target = "registry:" + file;
    }
    detail =
      "Grype could not complete the scan. Check its installation, database freshness and access to the selected target.";
    const config = join(directory, "scanner.yaml");
    await writeFile(config, "{}\n", { mode: 0o600 });
    const downloads = await grypeTemporaryDirectory();
    const grype = options.grype ?? "grype";
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      GRYPE_DB_VALIDATE_AGE: "true",
      GRYPE_CHECK_FOR_APP_UPDATE: "false",
      ...(downloads ? { TMPDIR: downloads } : {}),
    };
    /* A failed update is not yet a failed scan: the database already
     * installed may still be fresh enough, and the scan says if it is not.
     * If the scan then fails, the update's failure is what to read. */
    let updateFailure: unknown = null;
    const update = options.offline
      ? Promise.resolve()
      : updateDatabase(
          grype,
          env,
          options.databaseUpdateTimeoutMs ?? DATABASE_UPDATE_TIMEOUT_MS,
        ).then(
          () => recordVulnerabilitySuccess("database", "grype"),
          (error: unknown) => {
            updateFailure = error;
            recordVulnerabilityFailure("database", "grype", error);
          },
        );
    const scan = () =>
      execute(grype, ["--config", config, "-q", "-o", "json", target], {
        cwd: directory,
        timeout: SCAN_TIMEOUT_MS,
        maxBuffer: 96 * 1024 * 1024,
        env: { ...env, GRYPE_DB_AUTO_UPDATE: "false" },
      }).then(({ stdout }) => stdout);
    /* While the update runs, what is installed may do. It may also be
     * missing, too old, or swapped out under the scan: then the update is
     * waited for after all, and the scan runs on what it brought. */
    const early = (await endsWithin(update, options.databaseUpdateWaitMs))
      ? null
      : await scan()
          .then((output) => (usesRecentDatabase(output) ? output : null))
          .catch(() => null);
    if (early === null) await update;
    const output =
      early ??
      (await scan().catch((error: unknown) => {
        if (updateFailure === null) throw error;
        detail =
          "Grype could not update its vulnerability database, and the one installed could not be used.";
        throw updateFailure;
      }));
    detail = "Grype returned an invalid or incomplete report.";
    reported = true;
    const report = object(JSON.parse(output));
    const descriptor = object(report.descriptor);
    const scannerVersion = required(descriptor.version);
    const found = advisoryFindings(report, file, scope);
    const databaseBuilt = reportDatabase(descriptor);
    if (!databaseBuilt) throw new Error("Unverified database");
    findings.push(...found);
    recordVulnerabilitySuccess("scanner", scope);
    checks.push({
      name: scope,
      checked: scope === "image" ? 1 : checked,
      complete: unresolved === 0,
      scannerVersion,
      databaseBuilt,
      detail: unresolved
        ? `${unresolved} lockfile entries could not be identified by package and version.`
        : file,
    });
  } catch (error) {
    if (reported) recordVulnerabilityProblem("scanner", scope, "invalid");
    else recordVulnerabilityFailure("scanner", scope, error);
    checks.push({
      name: scope,
      checked,
      complete: false,
      detail: withCause(detail, error),
    });
  } finally {
    // A temporary directory left behind must not throw away the report.
    if (directory)
      await rm(directory, { recursive: true, force: true }).catch(
        () => undefined,
      );
  }
}

export async function scanProject(
  options: ScanOptions,
): Promise<ProjectSecurityReport> {
  const root = resolve(options.root),
    checks: ScanCheck[] = [],
    findings: PublishSecurityFinding[] = [];
  let checkedFiles = 0;
  if (!options.only || options.only === "source") {
    try {
      const source = await scanProjectDirectory(root, {
        committed: options.committed,
        trackedFiles: options.trackedFiles,
        timeBudgetMs: options.sourceTimeBudgetMs,
      });
      checkedFiles = source.checkedFiles;
      findings.push(...source.findings);
      checks.push({
        name: "source",
        checked: checkedFiles,
        complete: source.complete,
        coverage: source.coverage,
        detail:
          source.stop && source.coverage
            ? describeSourceStop(source.stop, source.coverage)
            : source.complete
              ? "Project source"
              : "Source coverage was partial.",
        stop: source.stop,
      });
    } catch (error) {
      checks.push({
        name: "source",
        complete: false,
        checked: 0,
        detail: withCause("Project source could not be read.", error),
      });
    }
  }
  if (!options.only || options.only === "dependencies")
    await scanAdvisories(
      { ...options, root },
      "dependencies",
      checks,
      findings,
    );
  if (options.only === "image" || (!options.only && options.image))
    await scanAdvisories(options, "image", checks, findings);
  for (const check of checks) {
    if (
      check.complete ||
      (check.name === "source" &&
        findings.some((item) => item.rule === "scan-incomplete"))
    )
      continue;
    findings.push({
      rule: "scan-incomplete",
      severity: "info",
      title: "Incomplete " + check.name + " scan",
      file: check.name,
      summary: check.detail,
      fix: "Resolve the reported issue and run the scan again.",
      fingerprint: fingerprintOf("scan-incomplete", check.name, "coverage"),
      line: null,
      excerpt: null,
    });
  }
  return {
    schemaVersion: 1,
    complete: checks.every((c) => c.complete),
    checkedFiles,
    checks,
    findings,
    counts: countFindings(findings),
  };
}

export const scanExitCode = (report: ProjectSecurityReport) =>
  !report.complete ? 2 : report.counts.severe ? 1 : 0;
