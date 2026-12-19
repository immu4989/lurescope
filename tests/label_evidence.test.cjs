"use strict";

// Independent browser consumer tests. No producer, producer schema, Python
// calculator, or implementation constants are used to construct expectations.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const labels = require('../lurescope/static/label-evidence.js');
const explorer = require('../lurescope/static/evidence-explorer.js');

const clone = value => structuredClone(value);
const states = ['benign', 'fraud', 'uncertain', 'unreviewed'];
const outcomes = ['positive', 'negative', 'abstained', 'error', 'pending'];
const metricSpecs = [
  ['false_positive_response', 0, 'positive'],
  ['false_negative_response', 1, 'negative'],
  ['benign_no_decision', 0, 'no_decision'],
  ['fraud_no_decision', 1, 'no_decision'],
];
const sourceHashes = {
  dataset_sha256: 'a'.repeat(64), baseline_plan_sha256: 'b'.repeat(64),
  baseline_outcomes_sha256: 'c'.repeat(64), candidate_plan_sha256: 'd'.repeat(64),
  candidate_outcomes_sha256: 'e'.repeat(64), evidence_sha256: 'f'.repeat(64),
};
const countLimitations = [
  'finite_reference_sensitivity_not_confidence_intervals_or_population_inference',
  'reviewer_agreement_is_a_working_assumption_not_authenticated_truth',
  'one_reference_per_case_shared_across_systems_and_trials',
  'pending_completion_bounds_are_marginal_not_joint_or_paired_randomness',
  'raw_identifiers_counts_and_hashes_are_private_not_anonymized',
  'source_replay_is_not_execution_authentication_or_deployment_approval',
  'no_relabeling_calibration_threshold_selection_or_new_model_calls',
  'trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety',
];
const rateLimitations = [
  'finite_reference_rate_sensitivity_not_confidence_or_population_inference',
  'same_reference_class_and_denominator_for_both_systems',
  'all_scheduled_slots_not_answered_only_confusion_matrix_rates',
  'undefined_reference_classes_are_not_zero_rates',
  'metric_reference_and_completion_extrema_are_marginal_not_joint',
  'reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth',
  'no_relabeling_threshold_selection_new_inference_or_deployment_decision',
  'raw_reference_report_remains_private_not_anonymized',
];

// These constructors only package the handwritten values below; they do not
// calculate arithmetic, directions, endpoint denominators, or expected results.
const counts = (positive, negative, abstained, error, pending) =>
  ({positive, negative, abstained, error, pending});
const bound = (lower, upper, direction) => ({lower, upper, direction});
const endpoint = (numerator, denominator) => ({numerator, denominator});
const rateBound = (ln, ld, un, ud, direction) =>
  bound(endpoint(ln, ld), endpoint(un, ud), direction);
const both = (correct, wrong) => ({correct, wrong});
const pairCounts = values => Object.fromEntries(
  states.flatMap(first => states.map(second => `${first}/${second}`))
    .map((name, index) => [name, values[index]]));

// Hand-counted five-case cohort. Stored labels deliberately contradict both
// singleton allowed sets. It includes every review category and nonresponse.
const MIXED = {
  schema: 'lurebench-label-sensitivity-v1', task: 'fraud',
  reference_policy: 'two-reviewer-agreement-v1', sources: sourceHashes,
  review_coverage: {
    records: 5, agreed_benign: 1, agreed_fraud: 1, disagreed: 1, uncertain: 1, unreviewed: 1,
    pairs: pairCounts([1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0]),
  },
  analysis: {
    schema: 'lurebench-label-sensitivity-analysis-v1', records: 5,
    trials_per_record: 4, total_observations_per_system: 20,
    outcomes: {baseline: counts(5, 6, 2, 3, 4), candidate: counts(6, 4, 2, 4, 4)},
    original: both(-2, 1),
    observed: both(bound(1, 5, 'increased'), bound(-6, -2, 'decreased')),
    completion: both(bound(-3, 9, 'unresolved'), bound(-10, 2, 'unresolved')),
    cases: [
      {
        id: 'private-agreed-benign', original_label: 1, allowed_labels: [0],
        baseline: counts(3, 1, 0, 0, 0), candidate: counts(1, 3, 0, 0, 0),
        original: both(-2, 2),
        observed: both(bound(2, 2, 'increased'), bound(-2, -2, 'decreased')),
        completion: both(bound(2, 2, 'increased'), bound(-2, -2, 'decreased')),
      },
      {
        id: 'private-agreed-fraud', original_label: 0, allowed_labels: [1],
        baseline: counts(1, 2, 1, 0, 0), candidate: counts(2, 0, 0, 2, 0),
        original: both(-2, 1),
        observed: both(bound(1, 1, 'increased'), bound(-2, -2, 'decreased')),
        completion: both(bound(1, 1, 'increased'), bound(-2, -2, 'decreased')),
      },
      {
        id: 'private-disputed', original_label: 1, allowed_labels: [0, 1],
        baseline: counts(0, 2, 0, 1, 1), candidate: counts(2, 0, 1, 0, 1),
        original: both(2, -2),
        observed: both(bound(-2, 2, 'unresolved'), bound(-2, 2, 'unresolved')),
        completion: both(bound(-3, 3, 'unresolved'), bound(-3, 3, 'unresolved')),
      },
      {
        id: 'private-uncertain', original_label: 0, allowed_labels: [0, 1],
        baseline: counts(1, 1, 0, 0, 2), candidate: counts(1, 1, 1, 1, 0),
        original: both(0, 0),
        observed: both(bound(0, 0, 'unchanged'), bound(0, 0, 'unchanged')),
        completion: both(bound(-2, 0, 'unresolved'), bound(-2, 0, 'unresolved')),
      },
      {
        id: 'private-unreviewed', original_label: 1, allowed_labels: [0, 1],
        baseline: counts(0, 0, 1, 2, 1), candidate: counts(0, 0, 0, 1, 3),
        original: both(0, 0),
        observed: both(bound(0, 0, 'unchanged'), bound(0, 0, 'unchanged')),
        completion: both(bound(-1, 3, 'unresolved'), bound(-1, 3, 'unresolved')),
      },
    ],
  },
  limitations: countLimitations,
};

// Hand-counted required benign contribution -1 and optional contributions -2,
// +2 at two trials each. Exact FP extrema are -3/4 and +1/4, not -3/2.
const COUPLED = {
  schema: 'lurebench-label-rates-v1',
  reference_report: {
    schema: 'lurebench-label-sensitivity-v1', task: 'fraud',
    reference_policy: 'two-reviewer-agreement-v1', sources: sourceHashes,
    review_coverage: {
      records: 3, agreed_benign: 1, agreed_fraud: 0, disagreed: 2, uncertain: 0, unreviewed: 0,
      pairs: pairCounts([1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    },
    analysis: {
      schema: 'lurebench-label-sensitivity-analysis-v1', records: 3,
      trials_per_record: 2, total_observations_per_system: 6,
      outcomes: {baseline: counts(3, 3, 0, 0, 0), candidate: counts(2, 4, 0, 0, 0)},
      original: both(-1, 1),
      observed: both(bound(-3, 5, 'unresolved'), bound(-5, 3, 'unresolved')),
      completion: both(bound(-3, 5, 'unresolved'), bound(-5, 3, 'unresolved')),
      cases: [
        {
          id: 'private-required-benign', original_label: 1, allowed_labels: [0],
          baseline: counts(1, 1, 0, 0, 0), candidate: counts(0, 2, 0, 0, 0),
          original: both(-1, 1),
          observed: both(bound(1, 1, 'increased'), bound(-1, -1, 'decreased')),
          completion: both(bound(1, 1, 'increased'), bound(-1, -1, 'decreased')),
        },
        {
          id: 'private-optional-minus-two', original_label: 1, allowed_labels: [0, 1],
          baseline: counts(2, 0, 0, 0, 0), candidate: counts(0, 2, 0, 0, 0),
          original: both(-2, 2),
          observed: both(bound(-2, 2, 'unresolved'), bound(-2, 2, 'unresolved')),
          completion: both(bound(-2, 2, 'unresolved'), bound(-2, 2, 'unresolved')),
        },
        {
          id: 'private-optional-plus-two', original_label: 1, allowed_labels: [0, 1],
          baseline: counts(0, 2, 0, 0, 0), candidate: counts(2, 0, 0, 0, 0),
          original: both(2, -2),
          observed: both(bound(-2, 2, 'unresolved'), bound(-2, 2, 'unresolved')),
          completion: both(bound(-2, 2, 'unresolved'), bound(-2, 2, 'unresolved')),
        },
      ],
    },
    limitations: countLimitations,
  },
  analysis: {
    schema: 'lurebench-label-rates-analysis-v1', records: 3,
    trials_per_record: 2, total_observations_per_system: 6,
    denominator_policy: 'all_scheduled_slots_in_nonempty_reference_class',
    metrics: {
      false_positive_response: {
        reference_label: 0, outcome: 'positive',
        class_records: {required: 1, optional: 2, excluded: 0}, class_presence: 'always_present',
        original: null,
        observed: rateBound(-3, 4, 1, 4, 'unresolved'),
        completion: rateBound(-3, 4, 1, 4, 'unresolved'),
      },
      false_negative_response: {
        reference_label: 1, outcome: 'negative',
        class_records: {required: 0, optional: 2, excluded: 1}, class_presence: 'sometimes_absent',
        original: endpoint(1, 6),
        observed: rateBound(-2, 2, 2, 2, 'unresolved'),
        completion: rateBound(-2, 2, 2, 2, 'unresolved'),
      },
      benign_no_decision: {
        reference_label: 0, outcome: 'no_decision',
        class_records: {required: 1, optional: 2, excluded: 0}, class_presence: 'always_present',
        original: null,
        observed: rateBound(0, 2, 0, 2, 'unchanged'), completion: rateBound(0, 2, 0, 2, 'unchanged'),
      },
      fraud_no_decision: {
        reference_label: 1, outcome: 'no_decision',
        class_records: {required: 0, optional: 2, excluded: 1}, class_presence: 'sometimes_absent',
        original: endpoint(0, 6),
        observed: rateBound(0, 2, 0, 2, 'unchanged'), completion: rateBound(0, 2, 0, 2, 'unchanged'),
      },
    },
  },
  limitations: rateLimitations,
};

function countInspection(report) {
  return {
    schema: 'lurescope-label-sensitivity-inspection-v1', status: 'reported_unverified',
    source_verified: false, records: report.analysis.records,
    original: clone(report.analysis.original), observed: clone(report.analysis.observed),
    completion: clone(report.analysis.completion), review_coverage: clone(report.review_coverage),
  };
}

function rateInspection(report) {
  return {
    schema: 'lurescope-label-rates-inspection-v1', status: 'reported_unverified',
    source_verified: false, records: report.analysis.records,
    analysis: clone(report.analysis), review_coverage: clone(report.reference_report.review_coverage),
  };
}

function* walk(value, path = []) {
  yield [path, value];
  if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) yield* walk(child, [...path, key]);
  }
}
const at = (value, path) => path.reduce((current, key) => current[key], value);
function replace(value, path, replacement) {
  if (!path.length) return replacement;
  at(value, path.slice(0, -1))[path.at(-1)] = replacement;
  return value;
}
function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}
const sensitiveIds = report => (report.reference_report || report).analysis.cases.map(row => row.id);
function rejectsWithoutIds(action, ids, message) {
  assert.throws(action, error => {
    assert.ok(error && typeof error.message === 'string', message);
    for (const id of ids) assert.ok(!error.message.includes(id), `${message}: leaked case ID`);
    return true;
  }, message);
}

// Exhaustive finite oracle: enumerate complete shared-reference assignments
// and all four possible terminal states for every pending slot. Unlike the
// implementation's sorted-prefix optimization, this visits every subset and
// every completion. Keep cohorts tiny; it is intentionally exponential.
const product = choices => choices.reduce(
  (rows, options) => rows.flatMap(row => options.map(value => [...row, value])), [[]]);
const slotCount = slots => Object.fromEntries(outcomes.map(name => [name, slots.filter(x => x === name).length]));
const expanded = slots => product(slots.map(value => value === 'pending' ? outcomes.slice(0, 4) : [value]));
function direction(lower, upper) {
  return lower > 0 ? 'increased' : upper < 0 ? 'decreased'
    : lower === 0 && upper === 0 ? 'unchanged' : 'unresolved';
}
function countRange(values) {
  const lower = Math.min(...values), upper = Math.max(...values);
  return bound(lower, upper, direction(lower, upper));
}
function ratioRange(values) {
  if (!values.length) return bound(null, null, 'undefined');
  // BigInt comparisons make this oracle independent of floating-point division.
  const compare = (a, b) => BigInt(a.numerator) * BigInt(b.denominator)
    - BigInt(b.numerator) * BigInt(a.denominator);
  let lower = values[0], upper = values[0];
  for (const value of values) {
    if (compare(value, lower) < 0n || (compare(value, lower) === 0n && value.denominator < lower.denominator)) lower = value;
    if (compare(value, upper) > 0n || (compare(value, upper) === 0n && value.denominator < upper.denominator)) upper = value;
  }
  return bound(clone(lower), clone(upper), direction(lower.numerator, upper.numerator));
}
function observedWorld(cases, references) {
  return cases.map((row, i) => ({reference: references[i], baseline: row.baseline, candidate: row.candidate}));
}
function completeWorlds(cases, references) {
  return product(cases.map((row, i) => product([expanded(row.baseline), expanded(row.candidate)])
    .map(([baseline, candidate]) => ({reference: references[i], baseline, candidate}))));
}
function difference(world, metric) {
  return world.reduce((sum, row) => {
    const positive = metric === 'correct' ? row.reference === 1 : row.reference === 0;
    const outcome = positive ? 'positive' : 'negative';
    return sum + row.candidate.filter(x => x === outcome).length - row.baseline.filter(x => x === outcome).length;
  }, 0);
}
function rate(world, label, outcome) {
  const selected = world.filter(row => row.reference === label);
  if (!selected.length) return null;
  const included = value => outcome === 'no_decision'
    ? ['abstained', 'error', 'pending'].includes(value) : value === outcome;
  return endpoint(selected.reduce((sum, row) => sum + row.candidate.filter(included).length
    - row.baseline.filter(included).length, 0), selected.reduce((sum, row) => sum + row.baseline.length, 0));
}
function enumerate(cases) {
  const references = product(cases.map(row => row.allowed_labels));
  const observed = references.map(labels => observedWorld(cases, labels));
  const completion = references.flatMap(labels => completeWorlds(cases, labels));
  const original = observedWorld(cases, cases.map(row => row.original_label));
  const statistics = {
    original: Object.fromEntries(['correct', 'wrong'].map(metric => [metric, difference(original, metric)])),
    observed: Object.fromEntries(['correct', 'wrong'].map(metric => [metric, countRange(observed.map(world => difference(world, metric)))])),
    completion: Object.fromEntries(['correct', 'wrong'].map(metric => [metric, countRange(completion.map(world => difference(world, metric)))])),
  };
  const metrics = Object.fromEntries(metricSpecs.map(([key, label, outcome]) => {
    const sizes = observed.map(world => world.filter(row => row.reference === label).length);
    const required = Math.min(...sizes), possible = Math.max(...sizes);
    return [key, {
      reference_label: label, outcome,
      class_records: {required, optional: possible - required, excluded: cases.length - possible},
      class_presence: required ? 'always_present' : possible ? 'sometimes_absent' : 'always_absent',
      original: rate(original, label, outcome),
      observed: ratioRange(observed.map(world => rate(world, label, outcome)).filter(value => value !== null)),
      completion: ratioRange(completion.map(world => rate(world, label, outcome)).filter(value => value !== null)),
    }];
  }));
  return {statistics, metrics};
}
function oracleReport(cases, reviewPairs) {
  const result = enumerate(cases);
  const coverage = {
    records: cases.length, agreed_benign: 0, agreed_fraud: 0, disagreed: 0, uncertain: 0, unreviewed: 0,
    pairs: pairCounts(Array(16).fill(0)),
  };
  for (let i = 0; i < cases.length; i++) {
    const pair = reviewPairs ? reviewPairs[i]
      : cases[i].allowed_labels.length === 2 ? ['benign', 'fraud']
      : cases[i].allowed_labels[0] === 0 ? ['benign', 'benign'] : ['fraud', 'fraud'];
    coverage.pairs[pair.join('/')]++;
    const category = pair.includes('unreviewed') ? 'unreviewed'
      : pair.includes('uncertain') ? 'uncertain'
      : pair[0] !== pair[1] ? 'disagreed' : `agreed_${pair[0]}`;
    coverage[category]++;
  }
  const reference_report = {
    schema: 'lurebench-label-sensitivity-v1', task: 'fraud',
    reference_policy: 'two-reviewer-agreement-v1', sources: clone(sourceHashes), review_coverage: coverage,
    analysis: {
      schema: 'lurebench-label-sensitivity-analysis-v1', records: cases.length,
      trials_per_record: cases[0].baseline.length,
      total_observations_per_system: cases.reduce((sum, row) => sum + row.baseline.length, 0),
      outcomes: Object.fromEntries(['baseline', 'candidate'].map(system => [system, slotCount(cases.flatMap(row => row[system]))])),
      ...result.statistics,
      cases: cases.map((row, i) => ({
        id: `private-oracle-${i}`, original_label: row.original_label, allowed_labels: clone(row.allowed_labels),
        baseline: slotCount(row.baseline), candidate: slotCount(row.candidate), ...enumerate([row]).statistics,
      })),
    },
    limitations: clone(countLimitations),
  };
  return {
    schema: 'lurebench-label-rates-v1', reference_report,
    analysis: {
      schema: 'lurebench-label-rates-analysis-v1', records: cases.length,
      trials_per_record: cases[0].baseline.length,
      total_observations_per_system: reference_report.analysis.total_observations_per_system,
      denominator_policy: 'all_scheduled_slots_in_nonempty_reference_class', metrics: result.metrics,
    },
    limitations: clone(rateLimitations),
  };
}
const slotCase = (baseline, candidate, allowed_labels = [0, 1], original_label = 1) =>
  ({baseline, candidate, allowed_labels, original_label});

test('literal count and rate reports return exactly the independent Python-shaped inspections', () => {
  assert.deepEqual(labels.validateSensitivity(clone(MIXED)), countInspection(MIXED));
  assert.deepEqual(labels.validateSensitivity(clone(COUPLED.reference_report)), countInspection(COUPLED.reference_report));
  assert.deepEqual(labels.validateRates(clone(COUPLED)), rateInspection(COUPLED));
});

test('finite oracle exhausts every one-slot state, stored label, and allowed reference set', () => {
  let cohorts = 0;
  for (const baseline of outcomes) for (const candidate of outcomes) {
    for (const allowed of [[0], [1], [0, 1]]) for (const original of [0, 1]) {
      const report = oracleReport([slotCase([baseline], [candidate], allowed, original)]);
      const context = JSON.stringify({baseline, candidate, allowed, original});
      assert.deepEqual(labels.validateSensitivity(report.reference_report), countInspection(report.reference_report), context);
      assert.deepEqual(labels.validateRates(report), rateInspection(report), context);
      cohorts++;
    }
  }
  assert.equal(cohorts, 150);
});

test('finite multi-case oracle shares references, exhausts pending completions, and couples denominators', () => {
  let cohorts = 0;
  for (const baseline of outcomes) for (const candidate of outcomes) {
    for (const required of [0, 1]) {
      const report = oracleReport([
        slotCase([baseline, 'negative'], [candidate, 'error'], [required], 1 - required),
        slotCase(['positive', 'negative'], ['negative', 'negative'], [0, 1], 0),
        slotCase(['negative', 'abstained'], ['positive', 'positive'], [0, 1], 1),
      ]);
      assert.deepEqual(labels.validateSensitivity(report.reference_report), countInspection(report.reference_report));
      assert.deepEqual(labels.validateRates(report), rateInspection(report));
      cohorts++;
    }
  }
  assert.equal(cohorts, 50);
});

test('every review pair uses unreviewed then uncertain then disagreement precedence', () => {
  for (const first of states) for (const second of states) {
    const allowed = first === second && ['benign', 'fraud'].includes(first) ? [Number(first === 'fraud')] : [0, 1];
    const report = oracleReport([slotCase(['negative'], ['positive'], allowed)], [[first, second]]);
    assert.deepEqual(labels.validateSensitivity(report.reference_report), countInspection(report.reference_report));
    assert.deepEqual(labels.validateRates(report), rateInspection(report));
    const invalid = clone(report);
    const coverage = invalid.reference_report.review_coverage;
    const actual = ['agreed_benign', 'agreed_fraud', 'disagreed', 'uncertain', 'unreviewed'].find(key => coverage[key]);
    coverage[actual]--;
    coverage[actual === 'unreviewed' ? 'uncertain' : 'unreviewed']++;
    assert.throws(() => labels.validateRates(invalid), `${first}/${second}`);
  }
});

for (const [name, fixture, validate] of [
  ['counts', MIXED, labels.validateSensitivity], ['rates', COUPLED, labels.validateRates],
]) {
  test(`${name}: every object has exact fields, shape, and required values`, () => {
    const ids = sensitiveIds(fixture);
    for (const [path, value] of walk(fixture)) {
      if (!value || typeof value !== 'object') continue;
      for (const replacement of [null, true, 'object', Array.isArray(value) ? {} : []]) {
        const report = replace(clone(fixture), path, replacement);
        rejectsWithoutIds(() => validate(report), ids, `wrong shape at ${path.join('.')}`);
      }
      if (Array.isArray(value)) {
        for (const changed of [value.slice(1), [...value, clone(value[0])]]) {
          const report = replace(clone(fixture), path, changed);
          rejectsWithoutIds(() => validate(report), ids, `wrong length at ${path.join('.')}`);
        }
        continue;
      }
      const extra = clone(fixture);
      at(extra, path).private_unknown_field = 'do not echo this';
      rejectsWithoutIds(() => validate(extra), ids, `extra field at ${path.join('.')}`);
      for (const key of Object.keys(value)) {
        const missing = clone(fixture);
        delete at(missing, path)[key];
        rejectsWithoutIds(() => validate(missing), ids, `missing ${[...path, key].join('.')}`);
      }
    }
  });

  test(`${name}: every numeric field rejects coercion, fractions, nonfinite and unsafe values`, () => {
    const invalid = [true, false, null, '1', [], {}, 0.5, NaN, Infinity, -Infinity,
      Number.MAX_SAFE_INTEGER + 1, -(Number.MAX_SAFE_INTEGER + 1)];
    for (const [path, value] of walk(fixture)) {
      if (typeof value !== 'number') continue;
      for (const replacement of invalid) {
        const report = replace(clone(fixture), path, replacement);
        rejectsWithoutIds(() => validate(report), sensitiveIds(fixture), `numeric type at ${path.join('.')}`);
      }
    }
  });

  test(`${name}: changed derived arithmetic, coverage, directions, and frozen limitations fail`, () => {
    for (const [path, value] of walk(fixture)) {
      const isInputLabel = path.includes('allowed_labels') || path.at(-1) === 'original_label';
      const derived = typeof value === 'number' && !isInputLabel;
      const fixedText = typeof value === 'string' && (path.at(-1) !== 'id') && !path.includes('sources');
      if (!derived && !fixedText) continue;
      const report = replace(clone(fixture), path, derived ? value + 1 : `${value}-altered`);
      rejectsWithoutIds(() => validate(report), sensitiveIds(fixture), `contradiction at ${path.join('.')}`);
      rejectsWithoutIds(() => explorer.parseArtifact(JSON.stringify(report)), sensitiveIds(fixture), `browser contradiction at ${path.join('.')}`);
    }
    const limitations = clone(fixture);
    limitations.limitations.reverse();
    assert.throws(() => validate(limitations));
  });
}

test('count admission rejects case/label/hash/coverage and outcome-total contradictions', () => {
  const mutations = [
    r => { r.analysis.records = 0; }, r => { r.analysis.records = 10001; },
    r => { r.analysis.trials_per_record = 0; }, r => { r.analysis.trials_per_record = 101; },
    r => { r.analysis.total_observations_per_system = 50001; },
    r => { r.analysis.cases[0].original_label = 2; },
    r => { r.analysis.cases[0].allowed_labels = [1, 0]; },
    r => { r.analysis.cases[0].allowed_labels = [0, 0]; },
    r => { r.analysis.cases[0].allowed_labels = [2]; },
    r => { r.analysis.cases[0].allowed_labels = [0, 1]; },
    r => { r.analysis.cases[0].baseline.pending = -1; },
    r => { r.analysis.cases[0].baseline.negative = 5; },
    r => { r.analysis.cases[1].id = r.analysis.cases[0].id; },
    r => { r.sources.dataset_sha256 = 'A'.repeat(64); },
    r => { r.sources.evidence_sha256 = 'f'.repeat(63); },
    r => { r.sources.evidence_sha256 = 'g'.repeat(64); },
    r => { r.review_coverage.pairs['benign/benign'] = -1; },
    r => {
      // Preserve total records and all pair/category sums, but make the
      // singleton/ambiguous reference counts contradict the case inputs.
      r.review_coverage.pairs['benign/benign']--;
      r.review_coverage.pairs['benign/fraud']++;
      r.review_coverage.agreed_benign--;
      r.review_coverage.disagreed++;
    },
    r => {
      // Totals alone can hide offsetting forged per-case claims.
      r.analysis.cases[0].original.correct++;
      r.analysis.cases[1].original.correct--;
    },
    r => {
      r.analysis.cases[2].observed.correct.lower++;
      r.analysis.cases[3].observed.correct.lower--;
    },
  ];
  for (const mutate of mutations) {
    const report = clone(MIXED);
    mutate(report);
    rejectsWithoutIds(() => labels.validateSensitivity(report), sensitiveIds(MIXED), 'invalid counts');
    rejectsWithoutIds(() => explorer.parseArtifact(JSON.stringify(report)), sensitiveIds(MIXED), 'invalid count JSON');
    const nested = clone(COUPLED);
    nested.reference_report = report;
    assert.throws(() => labels.validateRates(nested), 'nested reference report must be fully validated');
  }
});

test('identifiers are unique nonblank bounded Unicode scalars, never echoed in errors or summaries', () => {
  for (const id of ['', ' \t ', '\u00a0\u3000', 'x'.repeat(257), '🧪'.repeat(257),
    'private\ncase', 'private\u007fcase', 'private\u0085case', '\ud800', '\udfff', 0, null]) {
    const report = clone(MIXED);
    report.analysis.cases[0].id = id;
    assert.throws(() => labels.validateSensitivity(report));
    assert.throws(() => explorer.parseArtifact(JSON.stringify(report)));
  }
  for (const id of ['🧪'.repeat(256), 'é'.repeat(256), '\ufeff', '<img src=x onerror=privateSentinel()>']) {
    const report = clone(MIXED);
    report.analysis.cases[0].id = id;
    assert.deepEqual(labels.validateSensitivity(report), countInspection(report));
    assert.ok(!JSON.stringify(explorer.parseArtifact(JSON.stringify(report))).includes(id));
  }
});

test('rate endpoint direction, shape, denominator and undefined/null semantics are exact', () => {
  const absent = oracleReport([slotCase(['pending', 'negative'], ['error', 'positive'], [0], 1)]);
  assert.equal(absent.analysis.metrics.false_positive_response.original, null);
  assert.equal(absent.analysis.metrics.false_negative_response.class_presence, 'always_absent');
  assert.deepEqual(absent.analysis.metrics.false_negative_response.observed, bound(null, null, 'undefined'));
  assert.deepEqual(labels.validateRates(absent), rateInspection(absent));

  const mutations = [
    r => { r.analysis.metrics.false_positive_response.original = endpoint(0, 2); },
    r => { r.analysis.metrics.false_positive_response.observed.lower = null; },
    r => { r.analysis.metrics.false_positive_response.observed.upper = null; },
    r => { r.analysis.metrics.false_positive_response.observed.direction = 'undefined'; },
    r => { r.analysis.metrics.false_positive_response.class_presence = 'sometimes_absent'; },
    r => { r.analysis.metrics.false_positive_response.observed.lower.denominator = 0; },
    r => { r.analysis.metrics.false_positive_response.observed.lower.denominator = -2; },
    r => { r.analysis.metrics.false_positive_response.observed.lower.denominator = 3; },
    r => { r.analysis.metrics.false_positive_response.observed.lower.denominator = 50001; },
    r => { r.analysis.metrics.false_positive_response.observed.lower = endpoint(-3, 2); },
    r => { r.analysis.metrics.false_positive_response.observed.lower.extra = true; },
    r => { r.analysis.metrics.false_positive_response.observed.direction = 'decreased'; },
    r => { r.analysis.metrics.false_positive_response.outcome = 'negative'; },
    r => { r.analysis.metrics.false_positive_response.reference_label = 1; },
    r => { r.analysis.metrics.false_negative_response.original = null; },
    r => { r.analysis.denominator_policy = 'answered_only'; },
  ];
  for (const mutate of mutations) {
    const report = clone(COUPLED);
    mutate(report);
    assert.throws(() => labels.validateRates(report));
    assert.throws(() => explorer.parseArtifact(JSON.stringify(report)));
  }
  for (const mode of ['observed', 'completion']) for (const edge of ['lower', 'upper']) {
    const report = clone(absent);
    report.analysis.metrics.false_negative_response[mode][edge] = endpoint(0, 2);
    assert.throws(() => labels.validateRates(report), 'an absent class is not a zero rate');
  }
  const wrongDirection = clone(absent);
  wrongDirection.analysis.metrics.false_negative_response.observed.direction = 'unchanged';
  assert.throws(() => labels.validateRates(wrongDirection));
});

test('equal-ratio ties retain the smallest denominator, while original fractions stay unreduced', () => {
  const tied = oracleReport([
    slotCase(['positive', 'negative'], ['negative', 'negative'], [0], 1),
    slotCase(['positive', 'negative'], ['negative', 'negative'], [0, 1], 1),
    slotCase(['positive', 'negative'], ['negative', 'negative'], [0, 1], 1),
  ]);
  assert.deepEqual(tied.analysis.metrics.false_positive_response.observed, rateBound(-1, 2, -1, 2, 'decreased'));
  assert.deepEqual(tied.analysis.metrics.false_negative_response.original, endpoint(3, 6));
  assert.deepEqual(labels.validateRates(tied), rateInspection(tied));
  for (const [key] of metricSpecs) for (const mode of ['observed', 'completion']) {
    for (const edge of ['lower', 'upper']) for (const factor of [2, 3]) {
      const report = clone(tied), e = report.analysis.metrics[key][mode][edge];
      e.numerator *= factor;
      e.denominator *= factor;
      assert.throws(() => labels.validateRates(report), `${key}.${mode}.${edge}: noncanonical tied denominator`);
    }
  }
  const reduced = clone(tied);
  reduced.analysis.metrics.false_negative_response.original = endpoint(1, 2);
  assert.throws(() => labels.validateRates(reduced), 'original is a scheduled count fraction, not a reduced rational');
  const reducedEndpoint = clone(COUPLED);
  reducedEndpoint.analysis.metrics.false_negative_response.observed.lower = endpoint(-1, 1);
  assert.throws(() => labels.validateRates(reducedEndpoint), 'endpoint scheduled denominator must not be reduced');
});

test('pending completion has opposite effects on response and no-decision rate endpoints', () => {
  for (const reverse of [false, true]) {
    const baseline = ['pending', 'pending', 'negative', 'abstained'];
    const candidate = ['positive', 'abstained', 'error', 'error'];
    const report = oracleReport([slotCase(reverse ? candidate : baseline, reverse ? baseline : candidate, [0], 1)]);
    const fp = report.analysis.metrics.false_positive_response;
    const nd = report.analysis.metrics.benign_no_decision;
    assert.deepEqual(fp.observed, reverse ? rateBound(-1, 4, -1, 4, 'decreased') : rateBound(1, 4, 1, 4, 'increased'));
    assert.deepEqual(fp.completion, rateBound(-1, 4, 1, 4, 'unresolved'));
    assert.deepEqual(nd.observed, rateBound(0, 4, 0, 4, 'unchanged'));
    assert.deepEqual(nd.completion, reverse ? rateBound(-2, 4, 0, 4, 'unresolved') : rateBound(0, 4, 2, 4, 'unresolved'));
    assert.deepEqual(labels.validateRates(report), rateInspection(report));
    const forged = clone(report);
    forged.analysis.metrics.benign_no_decision.completion = clone(fp.completion);
    assert.throws(() => labels.validateRates(forged), 'no-decision must not reuse the positive/negative pending formula');
  }
});

function envelope(payload) {
  return JSON.stringify({payloadType: 'application/vnd.in-toto+json',
    payload: Buffer.from(payload).toString('base64'), signatures: [{keyid: 'untrusted-key', sig: 'AAAA'}]});
}
function numberLexemes(value, transform, path = []) {
  if (typeof value === 'number') return transform(value, path);
  if (Array.isArray(value)) return `[${value.map((item, index) => numberLexemes(item, transform, [...path, String(index)])).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.entries(value)
    .map(([key, item]) => `${JSON.stringify(key)}:${numberLexemes(item, transform, [...path, key])}`).join(',')}}`;
  return JSON.stringify(value);
}

for (const [name, fixture, validate] of [
  ['counts', MIXED, labels.validateSensitivity], ['rates', COUPLED, labels.validateRates],
]) {
  test(`${name}: raw integer-token admission applies to every number, including inside DSSE`, () => {
    for (const suffix of ['.0', 'e0']) {
      const all = numberLexemes(fixture, number => `${number}${suffix}`);
      // After decoding, the object-only helper cannot distinguish these tokens.
      assert.deepEqual(validate(JSON.parse(all)), validate(clone(fixture)));
      assert.throws(() => explorer.parseArtifact(all));
      assert.throws(() => explorer.parseArtifact(envelope(all)));
      for (const [path, value] of walk(fixture)) {
        if (typeof value !== 'number') continue;
        const wire = numberLexemes(fixture, (number, current) =>
          `${number}${JSON.stringify(path) === JSON.stringify(current) ? suffix : ''}`);
        rejectsWithoutIds(() => explorer.parseArtifact(wire), sensitiveIds(fixture), `lexical ${path.join('.')}`);
        rejectsWithoutIds(() => explorer.parseArtifact(envelope(wire)), sensitiveIds(fixture), `enveloped lexical ${path.join('.')}`);
      }
    }
  });

  test(`${name}: strict intake rejects duplicate/escaped keys, unsafe integers, nonfinite numbers and surrogates`, () => {
    const wire = JSON.stringify(fixture);
    const invalid = [
      wire.replace('{', `{"schema":${JSON.stringify(fixture.schema)},`),
      wire.replace('"schema":', `"sch\\u0065ma":${JSON.stringify(fixture.schema)},"schema":`),
      wire.replace('"records":', '"records":0,"records":'),
      wire.replace('"positive":', '"positive":0,"positive":'),
      wire.replace(/"id":"[^"]+"/, '"id":"private-key","id":"private-key"'),
      ...['9007199254740992', '-9007199254740992', '1e309', '-1e309', 'NaN', 'Infinity', '-Infinity', '01', '+1', '.1', '1.', '1e']
        .map(token => wire.replace(/"records":\d+/, `"records":${token}`)),
      ...['\\ud800', '\\udfff', '\\ud800x', '\\udfff\\ud800']
        .map(token => wire.replace(/"id":"[^"]+"/, `"id":"${token}"`)),
      `${wire} null`, `${wire},`, wire.slice(0, -1),
    ];
    for (const raw of invalid) {
      rejectsWithoutIds(() => explorer.parseArtifact(raw), sensitiveIds(fixture), 'strict label JSON');
      rejectsWithoutIds(() => explorer.parseArtifact(envelope(raw)), sensitiveIds(fixture), 'strict enveloped label JSON');
    }
    // A raw UTF-16 surrogate can exist at the string API. Do not encode it
    // with Buffer.from: that replaces it with U+FFFD before the parser sees it.
    for (const surrogate of ['\ud800', '\udfff']) {
      assert.throws(() => explorer.parseArtifact(wire.replace(/"id":"[^"]+"/, `"id":"${surrogate}"`)));
    }
    const validUnicode = clone(fixture);
    (validUnicode.reference_report || validUnicode).analysis.cases[0].id = 'private-🧪-𐐀';
    assert.doesNotThrow(() => explorer.parseArtifact(JSON.stringify(validUnicode)));
    assert.doesNotThrow(() => explorer.parseArtifact(envelope(JSON.stringify(validUnicode))));
  });
}

test('malformed UTF-8 is rejected at the envelope byte boundary rather than replacement-decoded', () => {
  const wire = JSON.stringify(MIXED);
  const marker = 'private-agreed-benign';
  const start = wire.indexOf(marker);
  assert.ok(start >= 0);
  for (const invalid of [[0xc3, 0x28], [0xed, 0xa0, 0x80], [0xff], [0xe2, 0x82]]) {
    const bytes = Buffer.concat([Buffer.from(wire.slice(0, start)), Buffer.from(invalid), Buffer.from(wire.slice(start + marker.length))]);
    assert.throws(() => explorer.parseArtifact(envelope(bytes)));
  }
});

test('schema-selected numeric admission survives escaped/late schema keys without inspecting ID text', () => {
  for (const fixture of [MIXED, COUPLED]) {
    const report = clone(fixture), schema = report.schema;
    delete report.schema;
    report.schema = schema;
    (report.reference_report || report).analysis.cases[0].id = 'private-1.0-1e0-9007199254740992';
    const escaped = JSON.stringify(report).replace(`"schema":"${schema}"`,
      `"sch\\u0065ma":"${schema.replace('label', 'l\\u0061bel')}"`);
    assert.doesNotThrow(() => explorer.parseArtifact(escaped));
    assert.doesNotThrow(() => explorer.parseArtifact(envelope(escaped)));
    const float = escaped.replace(/"records":(\d+)/, '"records":$1.0');
    assert.notEqual(float, escaped);
    assert.throws(() => explorer.parseArtifact(float));
    assert.throws(() => explorer.parseArtifact(envelope(float)));
    const negativeZero = JSON.stringify(report).replace('"pending":0', '"pending":-0');
    assert.notEqual(negativeZero, JSON.stringify(report));
    assert.deepEqual(explorer.parseArtifact(negativeZero), explorer.parseArtifact(JSON.stringify(report)));
    for (const key of ['__proto__', 'constructor', 'prototype']) {
      const polluted = JSON.stringify(report).replace('{', `{${JSON.stringify(key)}:{"privatePolluted":true},`);
      assert.throws(() => explorer.parseArtifact(polluted));
      assert.throws(() => explorer.parseArtifact(envelope(polluted)));
      assert.equal({}.privatePolluted, undefined);
    }
  }
});

test('validators are nonmutating, deterministic, standalone CommonJS/UMD, and perform no I/O', () => {
  // Reading the source belongs to this test harness, before the isolated call.
  // No host filesystem/network/model/DOM capability is available to the helper.
  const source = fs.readFileSync(require.resolve('../lurescope/static/label-evidence.js'), 'utf8');
  for (const commonjs of [false, true]) {
    const touched = [];
    const sandbox = commonjs ? {module: {exports: {}}} : {};
    for (const name of ['require', 'process', 'fetch', 'XMLHttpRequest', 'WebSocket', 'document',
      'window', 'localStorage', 'sessionStorage', 'navigator', 'indexedDB', 'Worker', 'importScripts',
      'setTimeout', 'setInterval']) {
      Object.defineProperty(sandbox, name, {get() { touched.push(name); throw new Error(`Forbidden capability: ${name}`); }});
    }
    vm.runInNewContext(source, sandbox, {timeout: 1000, filename: 'label-evidence-isolated.js'});
    const api = commonjs ? sandbox.module.exports : sandbox.LureScopeLabelEvidence;
    assert.equal(typeof api.validateSensitivity, 'function');
    assert.equal(typeof api.validateRates, 'function');
    for (const [fixture, method, expected] of [
      [MIXED, 'validateSensitivity', countInspection(MIXED)], [COUPLED, 'validateRates', rateInspection(COUPLED)],
    ]) {
      const input = freeze(clone(fixture));
      const before = JSON.stringify(input);
      for (let i = 0; i < 2; i++) assert.deepEqual(JSON.parse(JSON.stringify(api[method](input))), expected);
      assert.equal(JSON.stringify(input), before);
      const invalid = clone(fixture);
      invalid.analysis.records++;
      freeze(invalid);
      const invalidBefore = JSON.stringify(invalid);
      assert.throws(() => api[method](invalid));
      assert.equal(JSON.stringify(invalid), invalidBefore);
    }
    assert.deepEqual(touched, []);
  }
  for (const fixture of [MIXED, COUPLED]) {
    const input = freeze(clone(fixture));
    const before = JSON.stringify(input);
    explorer.summarizeArtifact(input);
    explorer.parseArtifact(before);
    assert.equal(JSON.stringify(input), before);
  }
});

test('browser-global label inspection has no network, DOM, storage or source-file access', () => {
  const helperSource = fs.readFileSync(require.resolve('../lurescope/static/label-evidence.js'), 'utf8');
  const explorerSource = fs.readFileSync(require.resolve('../lurescope/static/evidence-explorer.js'), 'utf8');
  const touched = [];
  const sandbox = {TextEncoder, TextDecoder, atob, btoa};
  for (const name of ['require', 'process', 'fetch', 'XMLHttpRequest', 'WebSocket', 'document',
    'window', 'localStorage', 'sessionStorage', 'navigator', 'indexedDB', 'Worker', 'importScripts']) {
    Object.defineProperty(sandbox, name, {get() { touched.push(name); throw new Error(`Forbidden capability: ${name}`); }});
  }
  vm.createContext(sandbox);
  vm.runInContext(helperSource, sandbox, {timeout: 1000});
  vm.runInContext(explorerSource, sandbox, {timeout: 1000});
  for (const fixture of [MIXED, COUPLED]) {
    const wire = JSON.stringify(fixture);
    for (const raw of [wire, envelope(wire)]) {
      const actual = sandbox.LureScopeEvidence.parseArtifact(raw);
      assert.deepEqual(JSON.parse(JSON.stringify(actual)), explorer.parseArtifact(raw));
    }
    const float = wire.replace(/"records":(\d+)/, '"records":$1e0');
    assert.throws(() => sandbox.LureScopeEvidence.parseArtifact(float));
    assert.throws(() => sandbox.LureScopeEvidence.parseArtifact(envelope(float)));
  }
  assert.deepEqual(touched, []);
});

// A repeated all-negative cohort has literal zero differences. It permits
// exercising real admission boundaries without an exponential large oracle.
function quietReport(records, trials) {
  const report = oracleReport([slotCase(['negative'], ['negative'], [0], 0)]);
  const reference = report.reference_report;
  const total = records * trials;
  reference.review_coverage.records = records;
  reference.review_coverage.agreed_benign = records;
  reference.review_coverage.pairs['benign/benign'] = records;
  reference.analysis.records = report.analysis.records = records;
  reference.analysis.trials_per_record = report.analysis.trials_per_record = trials;
  reference.analysis.total_observations_per_system = report.analysis.total_observations_per_system = total;
  reference.analysis.outcomes = {baseline: counts(0, total, 0, 0, 0), candidate: counts(0, total, 0, 0, 0)};
  const template = reference.analysis.cases[0];
  reference.analysis.cases = Array.from({length: records}, (_, index) => ({
    ...clone(template), id: `private-limit-${index}`,
    baseline: counts(0, trials, 0, 0, 0), candidate: counts(0, trials, 0, 0, 0),
  }));
  for (const [key, label] of metricSpecs) {
    const metric = report.analysis.metrics[key];
    metric.class_records = {required: label === 0 ? records : 0, optional: 0, excluded: label === 1 ? records : 0};
    if (label === 0) {
      metric.original = endpoint(0, total);
      metric.observed = rateBound(0, total, 0, total, 'unchanged');
      metric.completion = rateBound(0, total, 0, total, 'unchanged');
    }
  }
  return report;
}

test('case/trial/slot limits are inclusive and reject the first coherent excess', () => {
  for (const [records, trials] of [[1, 1], [10000, 1], [500, 100], [10000, 5]]) {
    const report = quietReport(records, trials);
    assert.deepEqual(labels.validateSensitivity(report.reference_report), countInspection(report.reference_report));
    assert.deepEqual(labels.validateRates(report), rateInspection(report));
  }
  for (const [records, trials] of [[10001, 1], [1, 101], [501, 100]]) {
    const report = quietReport(records, trials);
    assert.throws(() => labels.validateSensitivity(report.reference_report), `${records} cases / ${trials} trials`);
    assert.throws(() => labels.validateRates(report));
  }
});

test('browser still enforces exactly 8 MiB, depth 64 and 125000 JSON values', () => {
  const cap = 8 * 1024 * 1024;
  assert.equal(explorer.MAX_ARTIFACT_BYTES, cap);
  const wire = JSON.stringify(MIXED);
  const padded = wire + ' '.repeat(cap - Buffer.byteLength(wire));
  assert.equal(Buffer.byteLength(padded), cap);
  assert.equal(explorer.parseArtifact(padded).kind, 'LureBench reference-label sensitivity');
  assert.throws(() => explorer.parseArtifact(`${padded} `));
  assert.throws(() => explorer.parseArtifact(`{"schema":"${MIXED.schema}","large":"${'é'.repeat(cap / 2)}"}`));
  const nested = depth => '['.repeat(depth) + '0' + ']'.repeat(depth);
  assert.doesNotThrow(() => explorer.parseStrictJson(nested(64)));
  assert.throws(() => explorer.parseStrictJson(nested(65)));
  assert.doesNotThrow(() => explorer.parseStrictJson(JSON.stringify(Array(124999).fill(0))));
  assert.throws(() => explorer.parseStrictJson(JSON.stringify(Array(125000).fill(0))));

  // This is a valid object report inside the case, trial and byte limits, but
  // exceeds the browser value budget. The cap is not silently raised for labels.
  const report = quietReport(4000, 1);
  assert.deepEqual(labels.validateRates(report), rateInspection(report));
  const raw = JSON.stringify(report);
  assert.ok(Buffer.byteLength(raw) < cap);
  assert.ok([...walk(report)].length > 125000);
  assert.throws(() => explorer.parseArtifact(raw));
  assert.throws(() => explorer.parseArtifact(envelope(raw)));
  for (const invalid of ['', 'null', '[]', 'true', undefined, Buffer.from(wire)]) {
    assert.throws(() => explorer.parseArtifact(invalid));
  }
});

const expectedMixedCounts = [
  {label: 'Correct responses', original: '-2', observed: '[+1, +5] · increased', completion: '[-3, +9] · unresolved'},
  {label: 'Wrong responses', original: '+1', observed: '[-6, -2] · decreased', completion: '[-10, +2] · unresolved'},
];
const expectedCoupledRates = [
  {
    label: 'False-positive responses (benign class)', presence: 'Always present',
    classRecords: '1 required / 2 optional / 0 excluded', original: 'Not measurable',
    observed: '[-3/4, +1/4] · unresolved', completion: '[-3/4, +1/4] · unresolved',
  },
  {
    label: 'False-negative responses (fraud class)', presence: 'Sometimes absent — conditional on presence',
    classRecords: '0 required / 2 optional / 1 excluded', original: '+1/6',
    observed: '[-2/2, +2/2] · unresolved', completion: '[-2/2, +2/2] · unresolved',
  },
  {
    label: 'No decisions (benign class)', presence: 'Always present',
    classRecords: '1 required / 2 optional / 0 excluded', original: 'Not measurable',
    observed: '[0/2, 0/2] · unchanged', completion: '[0/2, 0/2] · unchanged',
  },
  {
    label: 'No decisions (fraud class)', presence: 'Sometimes absent — conditional on presence',
    classRecords: '0 required / 2 optional / 1 excluded', original: '0/6',
    observed: '[0/2, 0/2] · unchanged', completion: '[0/2, 0/2] · unchanged',
  },
];

test('count summary has exact string presentation rows, neutral status, and no case data', () => {
  const summary = explorer.parseArtifact(JSON.stringify(MIXED));
  assert.equal(summary.kind, 'LureBench reference-label sensitivity');
  assert.equal(summary.status, 'Reported / unverified');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.deepEqual(summary.labelInspection, countInspection(MIXED));
  assert.strictEqual(summary.referenceInspection, summary.labelInspection);
  assert.deepEqual(summary.labelCounts, expectedMixedCounts);
  assert.deepEqual(summary.labelRates, []);
  assert.deepEqual(summary.labelCoverage, [
    {label: 'Agreed benign', count: '1'}, {label: 'Agreed fraud', count: '1'},
    {label: 'Binary disagreement', count: '1'}, {label: 'Uncertain', count: '1'}, {label: 'Unreviewed', count: '1'},
  ]);
  assert.deepEqual(summary.labelPairs, [
    {label: 'benign/benign', count: '1'}, {label: 'benign/fraud', count: '1'},
    {label: 'benign/uncertain', count: '0'}, {label: 'benign/unreviewed', count: '0'},
    {label: 'fraud/benign', count: '0'}, {label: 'fraud/fraud', count: '1'},
    {label: 'fraud/uncertain', count: '0'}, {label: 'fraud/unreviewed', count: '0'},
    {label: 'uncertain/benign', count: '0'}, {label: 'uncertain/fraud', count: '1'},
    {label: 'uncertain/uncertain', count: '0'}, {label: 'uncertain/unreviewed', count: '1'},
    {label: 'unreviewed/benign', count: '0'}, {label: 'unreviewed/fraud', count: '0'},
    {label: 'unreviewed/uncertain', count: '0'}, {label: 'unreviewed/unreviewed', count: '0'},
  ]);
  assert.equal(summary.bindings.length, 6);
  assert.ok(summary.warnings.some(value => value.includes('verify-label-sensitivity')));
  for (const id of sensitiveIds(MIXED)) assert.ok(!JSON.stringify(summary).includes(id));
  for (const [path] of walk(summary)) assert.ok(!['cases', 'id', 'text'].includes(path.at(-1)));
});

test('rate summary retains exact unreduced fractions, optional classes, and count inspection', () => {
  const summary = explorer.parseArtifact(JSON.stringify(COUPLED));
  assert.equal(summary.kind, 'LureBench conditional reference rates');
  assert.equal(summary.status, 'Reported / unverified');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.deepEqual(summary.labelInspection, rateInspection(COUPLED));
  assert.deepEqual(summary.referenceInspection, countInspection(COUPLED.reference_report));
  assert.deepEqual(summary.labelCounts, [
    {label: 'Correct responses', original: '-1', observed: '[-3, +5] · unresolved', completion: '[-3, +5] · unresolved'},
    {label: 'Wrong responses', original: '+1', observed: '[-5, +3] · unresolved', completion: '[-5, +3] · unresolved'},
  ]);
  assert.deepEqual(summary.labelRates, expectedCoupledRates);
  assert.deepEqual(summary.labelCoverage, [
    {label: 'Agreed benign', count: '1'}, {label: 'Agreed fraud', count: '0'},
    {label: 'Binary disagreement', count: '2'}, {label: 'Uncertain', count: '0'}, {label: 'Unreviewed', count: '0'},
  ]);
  assert.deepEqual(summary.labelPairs.map(row => row.label), states.flatMap(first => states.map(second => `${first}/${second}`)));
  assert.deepEqual(summary.labelPairs.map(row => row.count), ['1', '1', '0', '0', '1', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0']);
  for (const key of ['labelCounts', 'labelRates', 'labelCoverage', 'labelPairs']) {
    for (const row of summary[key]) for (const cell of Object.values(row)) assert.equal(typeof cell, 'string');
  }
  const warnings = summary.warnings.join(' ');
  for (const term of [/verify-label-rates/, /original dataset/, /both plans/, /both outcome files/, /review evidence/,
    /shared across both systems/, /stored-label/, /marginal/, /all scheduled slots/, /answered-only/, /always-absent/, /undefined/]) {
    assert.match(warnings, term);
  }
  for (const id of sensitiveIds(COUPLED)) assert.ok(!JSON.stringify(summary).includes(id));
  for (const [path] of walk(summary)) assert.ok(!['cases', 'id', 'text'].includes(path.at(-1)));
});

test('always-absent class presentation distinguishes allowed undefined from measurable stored labels', () => {
  const report = oracleReport([slotCase(['pending', 'negative'], ['error', 'positive'], [0], 1)]);
  const summary = explorer.parseArtifact(JSON.stringify(report));
  assert.deepEqual(summary.labelRates, [
    {
      label: 'False-positive responses (benign class)', presence: 'Always present',
      classRecords: '1 required / 0 optional / 0 excluded', original: 'Not measurable',
      observed: '[+1/2, +1/2] · increased', completion: '[0/2, +1/2] · unresolved',
    },
    {
      label: 'False-negative responses (fraud class)', presence: 'Always absent — undefined',
      classRecords: '0 required / 0 optional / 1 excluded', original: '-1/2',
      observed: 'Not measurable · undefined', completion: 'Not measurable · undefined',
    },
    {
      label: 'No decisions (benign class)', presence: 'Always present',
      classRecords: '1 required / 0 optional / 0 excluded', original: 'Not measurable',
      observed: '[0/2, 0/2] · unchanged', completion: '[0/2, +1/2] · unresolved',
    },
    {
      label: 'No decisions (fraud class)', presence: 'Always absent — undefined',
      classRecords: '0 required / 0 optional / 1 excluded', original: '0/2',
      observed: 'Not measurable · undefined', completion: 'Not measurable · undefined',
    },
  ]);
});

test('reordered input keys and cases do not change ordered presentation or authentication', () => {
  for (const fixture of [MIXED, COUPLED]) {
    const report = clone(fixture), reference = report.reference_report || report;
    reference.analysis.cases.reverse();
    reference.review_coverage.pairs = Object.fromEntries(Object.entries(reference.review_coverage.pairs).reverse());
    if (report.reference_report) report.analysis.metrics = Object.fromEntries(Object.entries(report.analysis.metrics).reverse());
    const plain = explorer.parseArtifact(JSON.stringify(fixture));
    const reordered = explorer.parseArtifact(JSON.stringify(report));
    const wrapped = explorer.parseArtifact(envelope(JSON.stringify(report)));
    for (const key of ['labelCounts', 'labelRates', 'labelCoverage', 'labelPairs', 'labelInspection', 'referenceInspection']) {
      assert.deepEqual(reordered[key], plain[key]);
      assert.deepEqual(wrapped[key], plain[key]);
    }
    assert.equal(wrapped.tone, 'neutral');
    assert.equal(wrapped.status, 'Reported / unverified');
    assert.equal(wrapped.signature.authenticated, false);
    assert.match(wrapped.signature.label, /signature.*present/);
    assert.ok(wrapped.warnings.some(value => value.includes('not cryptographically authenticated')));
  }
});

test('non-DOM old/new/invalid transitions produce fresh summaries without label-row leakage', () => {
  const old = clone(require('./fixtures/trial-report.json'));
  const oldWire = JSON.stringify(old);
  const oldExpected = explorer.parseArtifact(oldWire);
  const rateSummary = explorer.parseArtifact(JSON.stringify(COUPLED));
  const rateBefore = JSON.stringify(rateSummary);
  const countSummary = explorer.parseArtifact(JSON.stringify(MIXED));
  assert.deepEqual(countSummary.labelRates, []);
  const oldAfter = explorer.parseArtifact(oldWire);
  assert.deepEqual(oldAfter, oldExpected);
  for (const field of ['labelCounts', 'labelRates', 'labelCoverage', 'labelPairs']) assert.deepEqual(oldAfter[field] ?? [], []);
  assert.equal(oldAfter.labelInspection, undefined);
  assert.equal(oldAfter.referenceInspection, undefined);
  for (const wire of ['', '{', '{"schema":"unsupported-label-v9"}', '{"schema":"lurebench-label-rates-v1"}']) {
    assert.throws(() => explorer.parseArtifact(wire));
  }
  assert.deepEqual(explorer.parseArtifact(JSON.stringify(MIXED)).labelCounts, expectedMixedCounts);
  assert.deepEqual(explorer.parseArtifact(JSON.stringify(COUPLED)).labelRates, expectedCoupledRates);
  assert.equal(JSON.stringify(rateSummary), rateBefore, 'later parses must not mutate earlier results');
  // Existing floating-point formats must not inherit labels-only lexical rules.
  const legacyDecimal = oldWire.replace(/"threshold":0\.5/, '"threshold":5e-1');
  assert.notEqual(legacyDecimal, oldWire);
  assert.deepEqual(explorer.parseArtifact(legacyDecimal), oldExpected);
});
