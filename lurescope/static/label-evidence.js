/* Independent, object-only inspection of finite reference-label reports.
 * The caller owns bounded strict JSON/UTF-8 admission, including numeric token
 * spelling: a decoded JavaScript number cannot distinguish 1 from 1.0 or 1e0.
 * Arithmetic agreement does not authenticate sources, reviews or execution.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else if (typeof define === "function" && define.amd) define([], factory);
  else root.LureScopeLabelEvidence = factory();
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MAX_CASES = 10_000;
  const MAX_TRIALS = 100;
  const MAX_OBSERVATIONS = 50_000;
  const COUNTS = ["positive", "negative", "abstained", "error", "pending"];
  const SYSTEMS = ["baseline", "candidate"];
  const COUNT_METRICS = ["correct", "wrong"];
  const INTERVALS = ["observed", "completion"];
  const STATES = ["benign", "fraud", "uncertain", "unreviewed"];
  const CATEGORIES = ["agreed_benign", "agreed_fraud", "disagreed", "uncertain", "unreviewed"];
  const SOURCES = [
    "dataset_sha256", "baseline_plan_sha256", "baseline_outcomes_sha256",
    "candidate_plan_sha256", "candidate_outcomes_sha256", "evidence_sha256",
  ];
  const COUNT_LIMITATIONS = [
    "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
    "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
    "one_reference_per_case_shared_across_systems_and_trials",
    "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
    "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
    "source_replay_is_not_execution_authentication_or_deployment_approval",
    "no_relabeling_calibration_threshold_selection_or_new_model_calls",
    "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety",
  ];
  const RATE_LIMITATIONS = [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized",
  ];
  const RATE_METRICS = [
    ["false_positive_response", 0, "positive"],
    ["false_negative_response", 1, "negative"],
    ["benign_no_decision", 0, "no_decision"],
    ["fraud_no_decision", 1, "no_decision"],
  ];
  const PAIRS = [];
  for (const first of STATES) {
    for (const second of STATES) PAIRS.push(first + "/" + second);
  }

  function fail() {
    // Never include untrusted keys, identifiers, values or exception messages.
    throw new Error("Label evidence is malformed or contradicts the report contract");
  }

  function dataProperty(value, key) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) fail();
  }

  function fields(value, names) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) fail();
    // Admit ordinary records (including another realm's JSON objects and
    // null-prototype records), not instances with application behavior.
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== null && Object.getPrototypeOf(prototype) !== null) fail();
    if (Reflect.ownKeys(value).length !== names.length) fail();
    for (const name of names) dataProperty(value, name);
    return value;
  }

  function list(value, length) {
    if (!Array.isArray(value) || value.length !== length ||
        Reflect.ownKeys(value).length !== length + 1) fail();
    // Sparse arrays, accessor elements and extra properties are not JSON lists.
    for (let index = 0; index < length; index += 1) dataProperty(value, String(index));
    return value;
  }

  function integer(value, minimum, maximum) {
    if (!Number.isSafeInteger(value) || value < minimum || value > maximum) fail();
    return value === 0 ? 0 : value;
  }

  function equal(actual, expected) {
    // Recurse ONLY through the locally constructed expected shape. Arbitrarily
    // deep or cyclic input cannot choose the recursion depth or traversal path.
    if (Array.isArray(expected)) {
      list(actual, expected.length);
      for (let index = 0; index < expected.length; index += 1) equal(actual[index], expected[index]);
    } else if (expected !== null && typeof expected === "object") {
      const names = Object.keys(expected);
      fields(actual, names);
      for (const name of names) equal(actual[name], expected[name]);
    } else if (typeof expected === "number") {
      if (!Number.isSafeInteger(actual) || actual !== expected) fail();
    } else if (actual !== expected) fail();
  }

  function identifier(value, identifiers) {
    // Python len(str) counts Unicode scalar values, not UTF-16 code units.
    // Python strip() includes U+0085 but not JavaScript trim()'s U+FEFF.
    if (typeof value !== "string" || value.length === 0 || value.length > 512) fail();
    let length = 0;
    let nonblank = false;
    for (const point of value) {
      const code = point.codePointAt(0);
      length += 1;
      // Unicode Cc and Cs are exactly these ranges; format characters are OK.
      if (length > 256 || code <= 0x1f || (code >= 0x7f && code <= 0x9f) ||
          (code >= 0xd800 && code <= 0xdfff)) fail();
      if (!/^[\u0009-\u000d\u001c-\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$/.test(point)) {
        nonblank = true;
      }
    }
    if (!nonblank || identifiers.has(value)) fail();
    identifiers.add(value);
  }

  function direction(lower, upper) {
    if (lower > 0) return "increased";
    if (upper < 0) return "decreased";
    if (lower === 0 && upper === 0) return "unchanged";
    return "unresolved";
  }

  function bound(lower, upper) {
    return {lower, upper, direction: direction(lower, upper)};
  }

  function validateCase(value, trials, identifiers) {
    const entry = fields(value, [
      "id", "original_label", "allowed_labels", "baseline", "candidate",
      "original", "observed", "completion",
    ]);
    identifier(entry.id, identifiers);
    integer(entry.original_label, 0, 1);
    const labels = entry.allowed_labels;
    if (!Array.isArray(labels) || (labels.length !== 1 && labels.length !== 2)) fail();
    list(labels, labels.length);
    for (const label of labels) integer(label, 0, 1);
    if (labels.length === 2 && (labels[0] !== 0 || labels[1] !== 1)) fail();
    for (const system of SYSTEMS) {
      const counts = fields(entry[system], COUNTS);
      let total = 0;
      for (const name of COUNTS) total += integer(counts[name], 0, trials);
      if (total !== trials) fail();
    }
    return entry;
  }

  function caseStatistics(entry) {
    const baseline = entry.baseline;
    const candidate = entry.candidate;
    const statistics = {original: {}, observed: {}, completion: {}};
    for (const metric of COUNT_METRICS) {
      const differences = [0, 1].map(reference => {
        const count = (reference === 1) === (metric === "correct") ? "positive" : "negative";
        return candidate[count] - baseline[count];
      });
      const permitted = entry.allowed_labels.map(reference => differences[reference]);
      const lower = Math.min(...permitted);
      const upper = Math.max(...permitted);
      statistics.original[metric] = differences[entry.original_label];
      statistics.observed[metric] = bound(lower, upper);
      statistics.completion[metric] = bound(lower - baseline.pending, upper + candidate.pending);
    }
    return statistics;
  }

  function validateCoverage(value, records, references) {
    const coverage = fields(value, ["records", ...CATEGORIES, "pairs"]);
    const pairs = fields(coverage.pairs, PAIRS);
    const expected = {
      records, agreed_benign: 0, agreed_fraud: 0, disagreed: 0,
      uncertain: 0, unreviewed: 0, pairs: {},
    };
    let total = 0;
    for (const first of STATES) {
      for (const second of STATES) {
        const name = first + "/" + second;
        const count = integer(pairs[name], 0, records);
        expected.pairs[name] = count;
        total += count;
        const category = first === "unreviewed" || second === "unreviewed" ? "unreviewed"
          : first === "uncertain" || second === "uncertain" ? "uncertain"
          : first !== second ? "disagreed" : "agreed_" + first;
        expected[category] += count;
      }
    }
    if (total !== records) fail();
    equal(coverage, expected);
    if (references[0] !== expected.agreed_benign || references[1] !== expected.agreed_fraud ||
        references[2] !== expected.disagreed + expected.uncertain + expected.unreviewed) fail();
    return expected;
  }

  function validateSensitivity(value) {
    const report = fields(value, [
      "schema", "task", "reference_policy", "sources", "review_coverage", "analysis", "limitations",
    ]);
    equal(report.schema, "lurebench-label-sensitivity-v1");
    equal(report.task, "fraud");
    equal(report.reference_policy, "two-reviewer-agreement-v1");
    equal(report.limitations, COUNT_LIMITATIONS);
    const sources = fields(report.sources, SOURCES);
    for (const name of SOURCES) {
      const digest = sources[name];
      // Explicit length also excludes JavaScript $'s before-final-newline match.
      if (typeof digest !== "string" || digest.length !== 64 || !/^[0-9a-f]{64}$/.test(digest)) fail();
    }
    const analysis = fields(report.analysis, [
      "schema", "records", "trials_per_record", "total_observations_per_system",
      "outcomes", "original", "observed", "completion", "cases",
    ]);
    equal(analysis.schema, "lurebench-label-sensitivity-analysis-v1");
    const records = integer(analysis.records, 1, MAX_CASES);
    const trials = integer(analysis.trials_per_record, 1, MAX_TRIALS);
    const total = integer(analysis.total_observations_per_system, 1, MAX_OBSERVATIONS);
    if (total !== records * trials) fail();
    const cases = list(analysis.cases, records);
    const identifiers = new Set();
    const references = [0, 0, 0];
    const outcomes = {};
    for (const system of SYSTEMS) {
      outcomes[system] = {positive: 0, negative: 0, abstained: 0, error: 0, pending: 0};
    }
    const original = {correct: 0, wrong: 0};
    const edges = {
      observed: {correct: [0, 0], wrong: [0, 0]},
      completion: {correct: [0, 0], wrong: [0, 0]},
    };
    for (const value of cases) {
      const entry = validateCase(value, trials, identifiers);
      references[entry.allowed_labels.length === 2 ? 2 : entry.allowed_labels[0]] += 1;
      const statistics = caseStatistics(entry);
      for (const name of ["original", ...INTERVALS]) equal(entry[name], statistics[name]);
      for (const system of SYSTEMS) {
        for (const name of COUNTS) outcomes[system][name] += entry[system][name];
      }
      for (const metric of COUNT_METRICS) {
        original[metric] += statistics.original[metric];
        for (const mode of INTERVALS) {
          edges[mode][metric][0] += statistics[mode][metric].lower;
          edges[mode][metric][1] += statistics[mode][metric].upper;
        }
      }
    }
    const totals = {original};
    for (const mode of INTERVALS) {
      totals[mode] = {};
      for (const metric of COUNT_METRICS) totals[mode][metric] = bound(...edges[mode][metric]);
    }
    equal(analysis.outcomes, outcomes);
    for (const name of ["original", ...INTERVALS]) equal(analysis[name], totals[name]);
    const coverage = validateCoverage(report.review_coverage, records, references);
    return {
      schema: "lurescope-label-sensitivity-inspection-v1",
      status: "reported_unverified",
      source_verified: false,
      records,
      original: totals.original,
      observed: totals.observed,
      completion: totals.completion,
      review_coverage: coverage,
    };
  }

  function extreme(requiredSum, requiredRecords, optional, trials, lower) {
    // For each optional cardinality, a sorted prefix optimizes the numerator
    // with a fixed shared denominator. Visit all sizes, skipping empty classes.
    // Copy before sorting; none of the report's arrays are ever mutated.
    const ordered = optional.slice().sort((left, right) => lower ? left - right : right - left);
    let numerator = requiredSum;
    let denominator = trials * requiredRecords;
    let best = denominator ? {numerator, denominator} : null;
    for (const contribution of ordered) {
      numerator += contribution;
      denominator += trials;
      if (best !== null) {
        // Cross products are at most 50,000 squared: exact JS integers, not
        // 32-bit bitwise arithmetic or floating-point ratio comparisons.
        const comparison = numerator * best.denominator - best.numerator * denominator;
        if ((lower && comparison >= 0) || (!lower && comparison <= 0)) continue;
      }
      // Strict improvement only: ties retain the smallest class/denominator.
      // Never reduce the chosen fraction, even when its numerator is zero.
      best = {numerator, denominator};
    }
    return best;
  }

  function rateInterval(lower, upper) {
    return {
      lower, upper,
      direction: lower === null ? "undefined" : direction(lower.numerator, upper.numerator),
    };
  }

  function rateMetric(cases, trials, reference, outcome) {
    let required = 0;
    let excluded = 0;
    let originalRecords = 0;
    let originalSum = 0;
    const requiredSums = [0, 0, 0];
    const optional = [[], [], []];
    for (const entry of cases) {
      const baseline = entry.baseline;
      const candidate = entry.candidate;
      let difference;
      let contributions;
      if (outcome === "no_decision") {
        difference = candidate.abstained + candidate.error + candidate.pending -
          baseline.abstained - baseline.error - baseline.pending;
        // Pending already counts as no-decision, so completion removes the
        // candidate's pending for the lower edge, the baseline's for the upper.
        contributions = [difference, difference - candidate.pending, difference + baseline.pending];
      } else {
        difference = candidate[outcome] - baseline[outcome];
        contributions = [difference, difference - baseline.pending, difference + candidate.pending];
      }
      // Stored labels can fall outside the allowed references, including an
      // empty original class when the allowed class is always present.
      if (entry.original_label === reference) {
        originalRecords += 1;
        originalSum += difference;
      }
      if (entry.allowed_labels.length === 1 && entry.allowed_labels[0] === reference) {
        required += 1;
        for (let index = 0; index < 3; index += 1) requiredSums[index] += contributions[index];
      } else if (entry.allowed_labels.length === 2) {
        for (let index = 0; index < 3; index += 1) optional[index].push(contributions[index]);
      } else excluded += 1;
    }
    const optionalRecords = optional[0].length;
    const result = {
      reference_label: reference,
      outcome,
      class_records: {required, optional: optionalRecords, excluded},
      class_presence: required ? "always_present" : optionalRecords ? "sometimes_absent" : "always_absent",
      original: originalRecords ? {numerator: originalSum, denominator: trials * originalRecords} : null,
    };
    for (const [mode, lowerIndex, upperIndex] of [["observed", 0, 0], ["completion", 1, 2]]) {
      result[mode] = rateInterval(
        extreme(requiredSums[lowerIndex], required, optional[lowerIndex], trials, true),
        extreme(requiredSums[upperIndex], required, optional[upperIndex], trials, false),
      );
    }
    return result;
  }

  function validateRates(value) {
    const report = fields(value, ["schema", "reference_report", "analysis", "limitations"]);
    equal(report.schema, "lurebench-label-rates-v1");
    equal(report.limitations, RATE_LIMITATIONS);
    const referenceInspection = validateSensitivity(report.reference_report);
    const admitted = report.reference_report.analysis;
    const analysis = {
      schema: "lurebench-label-rates-analysis-v1",
      records: admitted.records,
      trials_per_record: admitted.trials_per_record,
      total_observations_per_system: admitted.total_observations_per_system,
      denominator_policy: "all_scheduled_slots_in_nonempty_reference_class",
      metrics: {},
    };
    for (const [name, reference, outcome] of RATE_METRICS) {
      analysis.metrics[name] = rateMetric(admitted.cases, admitted.trials_per_record, reference, outcome);
    }
    equal(report.analysis, analysis);
    return {
      schema: "lurescope-label-rates-inspection-v1",
      status: "reported_unverified",
      source_verified: false,
      records: admitted.records,
      analysis,
      review_coverage: referenceInspection.review_coverage,
    };
  }

  return {validateSensitivity, validateRates};
});
