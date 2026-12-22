import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  clearVulnerabilityHealthLog,
  vulnerabilityHealthEvents,
} from "../src/health";
import { scanProject } from "../src/scan";

const roots: string[] = [];
beforeEach(() => clearVulnerabilityHealthLog());
afterEach(async () => {
  clearVulnerabilityHealthLog();
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { force: true, recursive: true })),
  );
});

const project = async () => {
  const root = await mkdtemp(join(tmpdir(), "scan-health-"));
  roots.push(root);
  await writeFile(
    join(root, "bun.lock"),
    '{"lockfileVersion":1,"workspaces":{"":{}},"packages":{"a":["a@1.0.0"]}}',
  );
  return root;
};

const kinds = (series: "database" | "scanner") =>
  vulnerabilityHealthEvents(series).map((event) => event.kind);

test("a Grype that isn't installed is recorded as a configuration failure", async () => {
  const root = await project();
  await scanProject({ grype: join(root, "missing-grype"), root });
  expect(kinds("database")).toEqual(["configuration"]);
  expect(kinds("scanner")).toEqual(["configuration"]);
});

test("a report Grype can't make sense of is recorded as invalid", async () => {
  const root = await project();
  const grype = join(root, "grype");
  await writeFile(
    grype,
    '#!/bin/sh\nif [ "$1" = db ]; then exit 0; fi\necho "not a report"\n',
  );
  await chmod(grype, 0o755);
  const result = await scanProject({ grype, root });
  expect(result.complete).toBe(false);
  expect(kinds("database")).toEqual(["success"]);
  expect(kinds("scanner")).toEqual(["invalid"]);
});
