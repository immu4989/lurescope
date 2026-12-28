/* Run against an installed trusted wheel, not the source checkout. No network. */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

if (process.argv.length !== 3) throw new Error("Usage: node check_installed_browser.cjs INSTALLED_ROOT");
const root = fs.realpathSync(process.argv[2]);
const checkout = fs.realpathSync(path.join(__dirname, ".."));
const cwd = fs.realpathSync(process.cwd());
if (cwd === checkout || cwd.startsWith(checkout + path.sep)) throw new Error("Run outside the source checkout");
if (root === checkout || root.startsWith(checkout + path.sep)) throw new Error("Use an isolated installation");
const assets = path.join(root, "lurescope/static");
const guideBytes = fs.readFileSync(path.join(assets, "response.html"));
assert.ok(guideBytes.equals(fs.readFileSync(path.join(checkout, "lurescope/static/response.html"))),
  "Installed response guide differs from the checkout");
const guide = guideBytes.toString("utf8");
const lab = fs.readFileSync(path.join(assets, "index.html"), "utf8");
for (const anchor of ["english", "espanol"]) {
  assert.match(lab, new RegExp(`<a\\b[^>]*\\shref=["']static/response\\.html#${anchor}["']`),
    `Missing lab link to response guide #${anchor}`);
  assert.match(guide, new RegExp(`<[a-z][^>]*\\sid=["']${anchor}["']`),
    `Missing response guide target #${anchor}`);
}

const worksheet = fs.readFileSync(path.join(assets, "referrals.html"));
assert.ok(worksheet.equals(fs.readFileSync(path.join(checkout, "lurescope/static/referrals.html"))),
  "Installed referral worksheet differs from the checkout");
assert.match(lab, /<a\b[^>]*\shref=["']static\/referrals\.html["']/, "Missing lab link to referral worksheet");
const core = worksheet.toString("utf8").match(/<script id="referralCore">([\s\S]*?)<\/script>/);
assert.ok(core, "Missing referral worksheet core");
const context = vm.createContext({});
vm.runInContext(core[1], context, {filename: "referrals.html#referralCore"});
const {rates} = vm.runInContext(`routingBounds({
  population: 900, sample: 50, confirmed: 0, unresolved: 0,
  routed_fraud: 18, routed_benign: 72, routed_unresolved: 10, confidence_bps: 9500
})`, context);
assert.deepEqual({...rates.recall.low}, {numerator: 9, denominator: 34});
assert.deepEqual({...rates.false_positive_rate.high}, {numerator: 41, denominator: 466});

const review = fs.readFileSync(path.join(assets, "review.html"));
assert.ok(review.equals(fs.readFileSync(path.join(checkout, "lurescope/static/review.html"))),
  "Installed review worksheet differs from the checkout");
assert.match(lab, /<a\b[^>]*\shref=["']static\/review\.html["']/, "Missing lab link to review worksheet");
const reviewCore = review.toString("utf8").match(/<script id="reviewCore">([\s\S]*?)<\/script>/);
assert.ok(reviewCore, "Missing review worksheet core");
const reviewContext = vm.createContext({});
vm.runInContext(reviewCore[1], reviewContext, {filename: "review.html#reviewCore"});
const counts = "2,2,0\n2,2,2\n0,0,0";
const plan = reviewContext.reviewReserve(counts, "1", "2");
assert.equal(plan.feasible, true);
assert.equal(plan.minimum_reserved, 2);
assert.deepEqual([...plan.reserved], [0, 2, 0]);
assert.equal(plan.guaranteed_extra, 2);
assert.equal(plan.first_binding_deadline, 2);
assert.equal(plan.bottleneck, null);
const shortage = reviewContext.reviewReserve(counts, "1", "3");
assert.equal(shortage.feasible, false);
assert.equal(shortage.minimum_reserved, null);
assert.equal(shortage.reserved, null);
assert.equal(shortage.bottleneck.shortfall, 1);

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
for (const filename of ["index.html", "label-evidence.js", "evidence-explorer.js",
  "capacity-planner.js", "capacity-ui.js"]) {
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

// Independent literal oracle: one unreviewed two-trial case, with baseline
// negatives and candidate positives. Neither report comes from producer math.
const referenceReport = {
  schema: "lurebench-label-sensitivity-v1", task: "fraud",
  reference_policy: "two-reviewer-agreement-v1",
  sources: {
    dataset_sha256: "a".repeat(64), baseline_plan_sha256: "b".repeat(64),
    baseline_outcomes_sha256: "c".repeat(64), candidate_plan_sha256: "d".repeat(64),
    candidate_outcomes_sha256: "e".repeat(64), evidence_sha256: "f".repeat(64),
  },
  review_coverage: {
    records: 1, agreed_benign: 0, agreed_fraud: 0, disagreed: 0, uncertain: 0, unreviewed: 1,
    pairs: {
      "benign/benign": 0, "benign/fraud": 0, "benign/uncertain": 0, "benign/unreviewed": 0,
      "fraud/benign": 0, "fraud/fraud": 0, "fraud/uncertain": 0, "fraud/unreviewed": 0,
      "uncertain/benign": 0, "uncertain/fraud": 0,
      "uncertain/uncertain": 0, "uncertain/unreviewed": 0,
      "unreviewed/benign": 0, "unreviewed/fraud": 0,
      "unreviewed/uncertain": 0, "unreviewed/unreviewed": 1,
    },
  },
  analysis: {
    schema: "lurebench-label-sensitivity-analysis-v1",
    records: 1, trials_per_record: 2, total_observations_per_system: 2,
    outcomes: {
      baseline: {positive: 0, negative: 2, abstained: 0, error: 0, pending: 0},
      candidate: {positive: 2, negative: 0, abstained: 0, error: 0, pending: 0},
    },
    original: {correct: 2, wrong: -2},
    observed: {
      correct: {lower: -2, upper: 2, direction: "unresolved"},
      wrong: {lower: -2, upper: 2, direction: "unresolved"},
    },
    completion: {
      correct: {lower: -2, upper: 2, direction: "unresolved"},
      wrong: {lower: -2, upper: 2, direction: "unresolved"},
    },
    cases: [{
      id: "synthetic-installed-reference", original_label: 1, allowed_labels: [0, 1],
      baseline: {positive: 0, negative: 2, abstained: 0, error: 0, pending: 0},
      candidate: {positive: 2, negative: 0, abstained: 0, error: 0, pending: 0},
      original: {correct: 2, wrong: -2},
      observed: {
        correct: {lower: -2, upper: 2, direction: "unresolved"},
        wrong: {lower: -2, upper: 2, direction: "unresolved"},
      },
      completion: {
        correct: {lower: -2, upper: 2, direction: "unresolved"},
        wrong: {lower: -2, upper: 2, direction: "unresolved"},
      },
    }],
  },
  limitations: [
    "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
    "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
    "one_reference_per_case_shared_across_systems_and_trials",
    "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
    "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
    "source_replay_is_not_execution_authentication_or_deployment_approval",
    "no_relabeling_calibration_threshold_selection_or_new_model_calls",
    "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety",
  ],
};
const rateReport = {
  schema: "lurebench-label-rates-v1", reference_report: referenceReport,
  analysis: {
    schema: "lurebench-label-rates-analysis-v1",
    records: 1, trials_per_record: 2, total_observations_per_system: 2,
    denominator_policy: "all_scheduled_slots_in_nonempty_reference_class",
    metrics: {
      false_positive_response: {
        reference_label: 0, outcome: "positive",
        class_records: {required: 0, optional: 1, excluded: 0},
        class_presence: "sometimes_absent", original: null,
        observed: {lower: {numerator: 2, denominator: 2},
          upper: {numerator: 2, denominator: 2}, direction: "increased"},
        completion: {lower: {numerator: 2, denominator: 2},
          upper: {numerator: 2, denominator: 2}, direction: "increased"},
      },
      false_negative_response: {
        reference_label: 1, outcome: "negative",
        class_records: {required: 0, optional: 1, excluded: 0},
        class_presence: "sometimes_absent", original: {numerator: -2, denominator: 2},
        observed: {lower: {numerator: -2, denominator: 2},
          upper: {numerator: -2, denominator: 2}, direction: "decreased"},
        completion: {lower: {numerator: -2, denominator: 2},
          upper: {numerator: -2, denominator: 2}, direction: "decreased"},
      },
      benign_no_decision: {
        reference_label: 0, outcome: "no_decision",
        class_records: {required: 0, optional: 1, excluded: 0},
        class_presence: "sometimes_absent", original: null,
        observed: {lower: {numerator: 0, denominator: 2},
          upper: {numerator: 0, denominator: 2}, direction: "unchanged"},
        completion: {lower: {numerator: 0, denominator: 2},
          upper: {numerator: 0, denominator: 2}, direction: "unchanged"},
      },
      fraud_no_decision: {
        reference_label: 1, outcome: "no_decision",
        class_records: {required: 0, optional: 1, excluded: 0},
        class_presence: "sometimes_absent", original: {numerator: 0, denominator: 2},
        observed: {lower: {numerator: 0, denominator: 2},
          upper: {numerator: 0, denominator: 2}, direction: "unchanged"},
        completion: {lower: {numerator: 0, denominator: 2},
          upper: {numerator: 0, denominator: 2}, direction: "unchanged"},
      },
    },
  },
  limitations: [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized",
  ],
};
const labels = require(path.join(assets, "label-evidence.js"));
const referenceText = JSON.stringify(referenceReport);
const rateText = JSON.stringify(rateReport);
const referenceInspection = labels.validateSensitivity(referenceReport);
const rateInspection = labels.validateRates(rateReport);
assert.deepEqual(referenceInspection, {
  schema: "lurescope-label-sensitivity-inspection-v1",
  status: "reported_unverified", source_verified: false, records: 1,
  original: referenceReport.analysis.original,
  observed: referenceReport.analysis.observed,
  completion: referenceReport.analysis.completion,
  review_coverage: referenceReport.review_coverage,
});
assert.deepEqual(rateInspection, {
  schema: "lurescope-label-rates-inspection-v1",
  status: "reported_unverified", source_verified: false, records: 1,
  analysis: rateReport.analysis, review_coverage: referenceReport.review_coverage,
});
assert.equal(JSON.stringify(referenceReport), referenceText);
assert.equal(JSON.stringify(rateReport), rateText);
const referenceSummary = evidence.parseArtifact(referenceText);
const rateSummary = evidence.parseArtifact(rateText);
assert.equal(referenceSummary.kind, "LureBench reference-label sensitivity");
assert.equal(rateSummary.kind, "LureBench conditional reference rates");
for (const summary of [referenceSummary, rateSummary]) {
  assert.equal(summary.status, "Reported / unverified");
  assert.equal(summary.tone, "neutral");
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.labelCounts.length, 2);
  assert.equal(summary.labelCoverage.length, 5);
  assert.equal(summary.labelPairs.length, 16);
  assert.deepEqual(summary.referenceInspection, referenceInspection);
  assert.ok(!JSON.stringify(summary).includes("synthetic-installed-reference"));
}
assert.deepEqual(referenceSummary.labelInspection, referenceInspection);
assert.equal(referenceSummary.referenceInspection, referenceSummary.labelInspection);
assert.equal(referenceSummary.labelRates.length, 0);
assert.deepEqual(rateSummary.labelInspection, rateInspection);
assert.equal(rateSummary.labelRates.length, 4);
const forgedReference = JSON.parse(referenceText);
forgedReference.analysis.observed.correct.lower = 2;
assert.throws(() => labels.validateSensitivity(forgedReference));
assert.throws(() => evidence.parseArtifact(JSON.stringify(forgedReference)));
const forgedRate = JSON.parse(rateText);
forgedRate.analysis.metrics.false_positive_response.class_presence = "always_present";
assert.throws(() => labels.validateRates(forgedRate));
assert.throws(() => evidence.parseArtifact(JSON.stringify(forgedRate)));
for (const text of [referenceText, rateText]) {
  for (const token of ["1.0", "1e0"]) {
    assert.throws(() => evidence.parseArtifact(text.replace('"records":1', `"records":${token}`)));
  }
}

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
console.log("PASS installed browser model, assets, referral and review worksheets, bounded reference/evidence views and unverified risk claims");
