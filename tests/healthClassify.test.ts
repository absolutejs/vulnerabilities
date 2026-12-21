import { afterEach, expect, test } from "bun:test";
import {
  clearVulnerabilityHealthLog,
  vulnerabilityHealthEvents,
  recordVulnerabilityFailure,
} from "../src/healthLog";

afterEach(() => clearVulnerabilityHealthLog());

test("an unparseable response is classified invalid", () => {
  recordVulnerabilityFailure(
    "database",
    "api",
    new Error("invalid JSON response from server"),
  );
  expect(vulnerabilityHealthEvents("database").at(-1)?.kind).toBe("invalid");
});
