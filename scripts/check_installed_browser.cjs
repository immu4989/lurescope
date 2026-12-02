/* Run against an installed trusted wheel, not the source checkout. No network. */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

if (process.argv.length !== 3) throw new Error("Usage: node check_installed_browser.cjs INSTALLED_ROOT");
const root = fs.realpathSync(process.argv[2]);
const checkout = fs.realpathSync(path.join(__dirname, ".."));
const cwd = fs.realpathSync(process.cwd());
if (cwd === checkout || cwd.startsWith(checkout + path.sep)) throw new Error("Run outside the source checkout");
if (root === checkout || root.startsWith(checkout + path.sep)) throw new Error("Use an isolated installation");
const assets = path.join(root, "lurescope/static");
const model = JSON.parse(fs.readFileSync(path.join(assets, "model.json"), "utf8"));
const engine = require(path.join(assets, "browser-engine.js"));
engine.setModel(model);
const result = engine.scoreMessage("Please verify your bank account");
assert.ok(Math.abs(result.fraud_probability - 0.8944714598915419) < 1e-5);
assert.equal(result.label, "fraud");
assert.ok(Number.isFinite(engine.scoreMessage("__proto__ constructor").fraud_probability));
const authVectors = JSON.parse(fs.readFileSync(path.join(__dirname, "../tests/fixtures/authentication-results.json"), "utf8"));
assert.equal(authVectors.profile, "asserted-authentication-results-subset-v1");
assert.equal(authVectors.cases.length, 43);
for (const item of authVectors.cases) {
  assert.deepEqual(engine.reportedAuthenticationFailures(item.headers), {
    failed: item.failed, incomplete: item.incomplete,
  });
}
for (const filename of ["index.html", "evidence-explorer.js", "capacity-planner.js", "capacity-ui.js"]) {
  assert.ok(fs.statSync(path.join(assets, filename)).size > 0, `Missing browser asset: ${filename}`);
}
const evidence = require(path.join(assets, "evidence-explorer.js"));
const fixture = fs.readFileSync(path.join(__dirname, "../tests/fixtures/cluster-uncertainty.json"), "utf8");
const uncertainty = evidence.parseArtifact(fixture);
assert.equal(uncertainty.kind, "LureBench detector uncertainty");
assert.equal(uncertainty.status, "Uncertainty only");
assert.equal(uncertainty.signature.authenticated, false);
assert.ok(uncertainty.metrics.some(m => m.label === "Records / resampling units" && m.value === "6 / 3"));
assert.ok(uncertainty.warnings.some(w => w.includes("verify-uncertainty")));
const altered = JSON.parse(fixture);
altered.metrics.recall.lower = -1;
assert.throws(() => evidence.summarizeArtifact(altered), /Invalid detector uncertainty report/);
const prediction = evidence.parseArtifact(fs.readFileSync(path.join(__dirname, "../tests/fixtures/prediction-import.json"), "utf8"));
assert.equal(prediction.kind, "External prediction import");
assert.equal(prediction.status, "Import claim · unverified");
assert.equal(prediction.signature.authenticated, false);
assert.equal(prediction.bindings.length, 4);
const trialFixture = fs.readFileSync(path.join(__dirname, "../tests/fixtures/trial-report.json"), "utf8");
const trialSummary = evidence.parseArtifact(trialFixture);
assert.equal(trialSummary.kind, "LureBench repeated trials");
assert.equal(trialSummary.status, "Reported completed with errors · unverified");
assert.equal(trialSummary.tone, "neutral");
assert.equal(trialSummary.signature.authenticated, false);
assert.deepEqual(trialSummary.trials.map(row => row.errors), ["0", "0", "1"]);
assert.ok(trialSummary.metrics.some(m => m.label.includes("decision flips") && m.value === "1 / 4"));
assert.ok(trialSummary.warnings.some(w => w.includes("verify-trials")));
const invalidTrial = JSON.parse(trialFixture);
invalidTrial.attempts.scored_fraction.value = 1;
assert.throws(() => evidence.summarizeArtifact(invalidTrial), /Invalid repeated-trial report/);
const groupFixture = fs.readFileSync(path.join(__dirname, "../tests/fixtures/trial-slice-report.json"), "utf8");
const groupSummary = evidence.parseArtifact(groupFixture);
assert.equal(groupSummary.kind, "LureBench operational groups");
assert.equal(groupSummary.status, "Reported incomplete · coverage gaps · unverified");
assert.equal(groupSummary.tone, "neutral");
assert.equal(groupSummary.signature.authenticated, false);
assert.equal(groupSummary.groups.length, 6);
assert.equal(groupSummary.groups[1].answered, "0 / 2 (0.0%)");
assert.equal(groupSummary.groups[2].state, "no records");
assert.equal(groupSummary.groups[3].nonresponses, "1 / 0 / 1");
assert.ok(groupSummary.warnings.some(w => w.includes("verify-trial-slices")));
const invalidGroup = JSON.parse(groupFixture);
invalidGroup.coverage.all_records_in_declared_values = true;
assert.throws(() => evidence.summarizeArtifact(invalidGroup), /Invalid operational-group report/);
const groupComparisonFixture = fs.readFileSync(path.join(__dirname, "../tests/fixtures/trial-slice-comparison.json"), "utf8");
const comparedGroups = evidence.parseArtifact(groupComparisonFixture);
assert.equal(comparedGroups.kind, "LureBench group comparison");
assert.equal(comparedGroups.tone, "neutral");
assert.equal(comparedGroups.signature.authenticated, false);
assert.equal(comparedGroups.comparisons.length, 7);
assert.equal(comparedGroups.comparisons[1].newWrong, "1");
assert.equal(comparedGroups.comparisons[1].removedWrong, "1");
assert.equal(comparedGroups.comparisons[3].state, "no records");
assert.equal(comparedGroups.comparisons[4].unresolved, "1");
assert.equal(comparedGroups.patternChanges.length, 63);
assert.equal(comparedGroups.frequencyChanges.length, 35);
assert.ok(comparedGroups.warnings.some(w => w.includes("verify-trial-slice-comparison")));
const invalidComparison = JSON.parse(groupComparisonFixture);
invalidComparison.groups[0].case_changes.new_any_wrong_response = 0;
assert.throws(() => evidence.summarizeArtifact(invalidComparison), /Invalid operational-group comparison/);
const gate = evidence.summarizeArtifact({
  schema: "https://github.com/immu4989/lurescope/spec/pilot-gate/v1",
  verdict: "pass", metrics: {}, failed_checks: ["contradictory"], limitations: [],
});
assert.equal(gate.status, "Reported pass · unverified");
assert.equal(gate.tone, "neutral");
assert.ok(gate.warnings.some(w => w.includes("shadow verify-gate")));
const proofClaim = {
  predicateType: "https://github.com/immu4989/lurescope/spec/lureproof/v0.2",
  predicate: {
    assessment: {fraud_probability: .1, threshold: .5, label: "benign",
      risk_tier: "review", evidence_codes: ["authentication_results_uninterpreted"]},
    resilience: {clean_flagged: false, attack_count: 4, eligible_attack_count: 0,
      evasion_count: 0, defense_recovery_count: 0},
  },
};
const proofSummary = evidence.summarizeArtifact(proofClaim);
assert.equal(proofSummary.status, "Reported review risk · unverified");
assert.equal(proofSummary.tone, "neutral");
assert.equal(proofSummary.signature.authenticated, false);
assert.ok(proofSummary.warnings.some(w => w.includes("lurescope verify")));
proofClaim.predicate.assessment.risk_tier = "low";
assert.throws(() => evidence.summarizeArtifact(proofClaim), /Invalid LureProof display claims/);
console.log("PASS installed browser model, assets, bounded evidence views and unverified risk claims");
