// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/vulnerabilities", name: "createVulnerabilityEvidence" },
  {
    from: "@absolutejs/vulnerabilities/health",
    name: "createVulnerabilityHealthChecks",
  },
];
function inspect(input, { absent, unknown }) {
  function vulnerabilities({
    api,
    object,
    text,
    get,
    errors,
    pending,
    limit,
    required,
    methods,
  }) {
    if (api === "createVulnerabilityHealthChecks") {
      if (get("freshness") !== absent && object("freshness")) {
        methods("freshness.store", "load");
        object("freshness.feeds");
      }
      return;
    }
    if (object("asset")) {
      text("asset.id");
      const kind = get("asset.kind");
      if (kind === unknown) pending.add("asset kind");
      else if (
        typeof kind !== "string" ||
        !["container", "host", "package", "repository"].includes(kind)
      )
        errors.add("Identify a container, host, package or repository asset");
    }
    const severities = [
      "critical",
      "high",
      "medium",
      "low",
      "negligible",
      "unknown",
    ];
    if (object("scan")) {
      text("scan.scanner");
      text("scan.scannedAt");
      if (get("scan.databaseBuiltAt") !== null) text("scan.databaseBuiltAt");
      for (const level of severities) {
        required("scan." + level);
        limit("scan." + level, 0);
      }
    }
    if (
      get("policy") !== absent &&
      object("policy") &&
      object("policy.maximums")
    )
      for (const level of severities) limit("policy.maximums." + level, 0);
  }
  vulnerabilities(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
