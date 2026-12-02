const test = require("node:test");
const assert = require("node:assert/strict");

const explorer = require("../lurescope/static/evidence-explorer.js");

const sha = character => character.repeat(64);

const trialFixture = () => structuredClone(require('./fixtures/trial-report.json'));
const sliceFixture = () => structuredClone(require('./fixtures/trial-slice-report.json'));
const groupComparisonFixture = () => structuredClone(require('./fixtures/trial-slice-comparison.json'));

test('group comparisons preserve new failures despite better pooled and unchanged group accuracy', () => {
  const summary = explorer.parseArtifact(JSON.stringify(groupComparisonFixture()));
  assert.equal(summary.kind, 'LureBench group comparison');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.status, 'Reported incomplete · coverage gaps · unverified');
  assert.equal(summary.comparisons.length, 7);
  assert.match(summary.comparisons[0].baseline, /25.0%/);
  assert.match(summary.comparisons[0].candidate, /75.0%/);
  const a = summary.comparisons[1];
  assert.match(a.baseline, /50.0%/); assert.match(a.candidate, /50.0%/);
  assert.equal(a.newWrong, '1'); assert.equal(a.removedWrong, '1');
  assert.equal(summary.comparisons[3].state, 'no records');
  assert.match(summary.comparisons[3].baseline, /Not measurable/);
  assert.equal(summary.comparisons[4].unresolved, '1');
  const wrong = summary.frequencyChanges.find(r => r.label === 'Declared: A' && r.metric === 'wrong');
  assert.deepEqual([wrong.increased, wrong.decreased, wrong.unchanged, wrong.unresolved], ['1', '1', '0', '0']);
  assert.equal(summary.patternChanges.length, 63);
  assert.equal(summary.frequencyChanges.length, 35);
  assert.equal(summary.bindings.length, 7);
  assert.ok(summary.warnings.some(w => w.includes('verify-trial-slice-comparison')));
  assert.ok(summary.warnings.some(w => w.includes('Removed wrong does not necessarily mean correct')));
  assert.ok(summary.warnings.some(w => w.includes('not source hashes')));
});

test('group comparison rejects malformed and contradictory displayed evidence', () => {
  const mutations = [
    r => r.task = 'toxicity', r => r.threshold = true, r => r.threshold = 1.1,
    r => r.pairing = 'paired', r => r.field = 'text', r => r.field = 'meta.a.b',
    r => r.sources.dataset_sha256 = 'bad', r => delete r.sources.baseline_slices_sha256,
    r => r.limitations.pop(), r => r.overall.extra = true, r => r.groups.pop(),
    r => r.groups[1].value = r.groups[0].value, r => r.groups[0].value = 'x'.repeat(257),
    r => r.groups[0].value = '\ud800', r => r.groups[0].value = '\n',
    r => r.groups[0].kind = 'missing', r => r.groups[3].value = 'secret',
    r => r.groups[0].study.records = true, r => r.groups[0].study.unique_texts = 0,
    r => r.groups[0].study.trials_per_record = 101, r => r.groups[2].state = 'completed',
    r => r.coverage.missing = false, r => r.coverage.empty_declared_values = 0,
    r => r.coverage.all_records_in_declared_values = true, r => r.state = 'completed',
    r => r.overall.baseline.detector.name = '', r => r.overall.candidate.detector.context = '\n',
    r => r.overall.baseline.attempts.confusion.tp = -1,
    r => r.overall.baseline.attempts.answered_only_accuracy.value = 1,
    r => r.groups[0].baseline.attempts.outcomes.pending = true,
    r => r.groups[0].candidate.attempts.errors.timeout = 1,
    r => r.groups[0].candidate.case_reliability.any_wrong_response.lower_count = 0,
    r => r.groups[0].candidate.case_reliability.any_wrong_response.lower = 0,
    r => r.groups[0].candidate.case_reliability.positive_cases_with_any_negative_response.denominator = 2,
    r => r.groups[0].case_changes.new_any_wrong_response = 0,
    r => r.groups[0].by_expected_class.positive.new_any_wrong_response = 0,
    r => r.groups[0].by_expected_class.positive.cases = false,
    r => r.groups[0].count_changes_by_expected_class.positive.cases = 2,
    r => r.groups[0].count_change_summary.wrong.increased = false,
    r => r.groups[0].count_change_summary.wrong.extra = 0,
    r => r.groups[0].count_changes_by_expected_class.positive.directions.wrong.increased = 0,
    r => r.groups[0].pattern_transitions.any_wrong_response.absent.present = 0,
    r => r.groups[0].pattern_transitions.any_wrong_response.absent.extra = 0,
    r => r.groups[3].case_changes.unresolved_pattern_comparison = 0,
    r => r.groups[0] = null, r => r.overall.study.records = 0,
  ];
  for (const mutate of mutations) {
    const value = groupComparisonFixture(); mutate(value);
    assert.throws(() => explorer.summarizeArtifact(value), /Invalid operational-group comparison/);
  }
});

test('group comparison reconciles coherent groups and count structures with overall', () => {
  const value = groupComparisonFixture();
  value.groups[1] = {...structuredClone(value.groups[0]), value: 'B'};
  assert.throws(() => explorer.summarizeArtifact(value), /Invalid operational-group comparison/);
  for (const field of ['case_changes', 'by_expected_class', 'pattern_transitions', 'count_change_summary', 'count_changes_by_expected_class']) {
    const r = groupComparisonFixture();
    r.overall[field] = structuredClone(r.groups[0][field]);
    assert.throws(() => explorer.summarizeArtifact(r), /Invalid operational-group comparison/);
  }
});

test('comparison hashes and envelopes never authenticate the groups; inspection is nonmutating', () => {
  const value = groupComparisonFixture();
  value.sources.dataset_sha256 = sha('a'); value.groups[0].value = '🧪';
  const before = JSON.stringify(value);
  const plain = explorer.parseArtifact(before);
  assert.equal(JSON.stringify(value), before);
  assert.equal(plain.comparisons[1].label, 'Declared: 🧪');
  const wrapped = explorer.summarizeArtifact({payloadType: 'application/vnd.in-toto+json',
    payload: Buffer.from(before).toString('base64'), signatures: [{keyid: 'untrusted', sig: 'AAAA'}]});
  assert.equal(wrapped.tone, 'neutral'); assert.equal(wrapped.signature.authenticated, false);
  assert.deepEqual(wrapped.comparisons, plain.comparisons);
});

test('offsetting frequency directions still need underlying events', () => {
  const value = groupComparisonFixture(), group = value.groups[0];
  // The net delta is zero and class/total direction counts agree, but neither
  // run has an error: one increase plus one decrease is impossible.
  group.count_change_summary.error = {increased: 1, decreased: 1, unchanged: 0, unresolved: 0};
  group.count_changes_by_expected_class.negative.directions.error = {increased: 1, decreased: 0, unchanged: 0, unresolved: 0};
  group.count_changes_by_expected_class.positive.directions.error = {increased: 0, decreased: 1, unchanged: 0, unresolved: 0};
  assert.throws(() => explorer.summarizeArtifact(value), /Invalid operational-group comparison/);
});

test('operational groups retain empty categories, nonresponses and coverage gaps', () => {
  const summary = explorer.parseArtifact(JSON.stringify(sliceFixture()));
  assert.equal(summary.kind, 'LureBench operational groups');
  assert.equal(summary.status, 'Reported incomplete · coverage gaps · unverified');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.groups.length, 6);
  assert.equal(summary.groups[1].answered, '0 / 2 (0.0%)');
  assert.equal(summary.groups[2].state, 'no records');
  assert.equal(summary.groups[2].answered, 'Not measurable (0 / 0)');
  assert.equal(summary.groups[3].nonresponses, '1 / 0 / 1');
  assert.equal(summary.bindings.length, 4);
  assert.ok(summary.warnings.some(w => w.includes('verify-trial-slices')));
  assert.ok(summary.warnings.some(w => w.includes('not source hashes')));
});

test('operational group intake rejects contradictions instead of hiding them', () => {
  const mutations = [
    r => r.coverage.declared = 6, r => r.coverage.missing = true,
    r => r.coverage.invalid = false, r => r.coverage.empty_declared_values = 0,
    r => r.coverage.all_records_in_declared_values = true,
    r => r.sources.dataset_sha256 = sha('a'), r => r.sources.slice_plan_sha256 = 'short',
    r => r.state = 'completed', r => r.field = 'meta.a.b', r => r.field = 'text',
    r => r.limitations.pop(), r => r.extra = true, r => r.groups.pop(),
    r => r.groups.push(structuredClone(r.groups[0])), r => r.groups = [],
    r => r.groups[0].value = '', r => r.groups[0].value = '\ud800',
    r => r.groups[0].value = 'x'.repeat(257), r => r.groups[0].value = 'line\nbreak',
    r => r.groups[1].value = r.groups[0].value, r => r.groups[3].value = 'unlisted-private',
    r => r.groups[3].kind = 'declared', r => r.groups[0].kind = 'missing',
    r => r.groups[2].state = 'completed', r => r.groups[0].study.unique_texts = 0,
    r => r.groups[0].study.records = 3, r => r.groups[0].study.trials_per_record = 3,
    r => r.groups[2].attempts.answered_only_accuracy.value = 1,
    r => r.groups[0].attempts.outcomes.error = 1,
    r => r.groups[0].per_trial[0].outcomes.scored = 0,
    r => r.groups[3].attempts.outcomes.pending = false,
    r => r.groups[0].case_reliability.any_wrong_response.lower = 1,
    r => r.groups[0].per_trial.pop(), r => r.groups[0].case_reliability = null,
    r => r.overall.attempts.answered_only_accuracy.value = 1,
    r => r.overall.sources.plan_sha256 = sha('b'), r => r.groups[0] = null,
  ];
  for (const mutate of mutations) {
    const value = sliceFixture(); mutate(value);
    assert.throws(() => explorer.summarizeArtifact(value), /Invalid (operational-group|repeated-trial) report/);
  }
});

test('individually coherent groups must also reconcile with the whole study', () => {
  const value = sliceFixture();
  const replacement = structuredClone(value.groups[1]);
  replacement.value = value.groups[0].value;
  value.groups[0] = replacement;
  value.coverage.declared = 2;
  assert.throws(() => explorer.summarizeArtifact(value), /Invalid operational-group/);
  const duplicate = sliceFixture();
  duplicate.overall.study.unique_texts = 1;
  assert.throws(() => explorer.summarizeArtifact(duplicate), /Invalid operational-group/);
});

test('source-like bindings or a signature cannot authenticate group membership', () => {
  const value = sliceFixture();
  value.sources.dataset_sha256 = value.overall.sources.dataset_sha256 = sha('a');
  const summary = explorer.summarizeArtifact({payloadType: 'application/vnd.in-toto+json',
    payload: Buffer.from(JSON.stringify(value)).toString('base64'), signatures: [{keyid: 'untrusted', sig: 'AAAA'}]});
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.tone, 'neutral');
  assert.ok(summary.warnings.some(w => w.includes('not cryptographically authenticated')));
});

test('group inspection is nonmutating and does not admit an empty whole study', () => {
  const value = sliceFixture();
  for (const row of value.groups) row.per_trial.reverse();
  const before = JSON.stringify(value);
  explorer.summarizeArtifact(value);
  assert.equal(JSON.stringify(value), before);
  const empty = value.groups[2];
  const top = {...value.overall, state: empty.state, study: empty.study,
    attempts: empty.attempts, per_trial: empty.per_trial, case_reliability: empty.case_reliability};
  assert.throws(() => explorer.summarizeArtifact(top), /Invalid repeated-trial/);
});

test('repeated trials retain errors, coverage and flips without a pass claim', () => {
  const summary = explorer.parseArtifact(JSON.stringify(trialFixture()));
  assert.equal(summary.kind, 'LureBench repeated trials');
  assert.equal(summary.status, 'Reported completed with errors · unverified');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.bindings.length, 3);
  assert.equal(summary.trials.length, 3);
  assert.deepEqual(summary.trials.map(row => row.errors), ['0', '0', '1']);
  assert.ok(summary.metrics.some(m => m.label === 'Correct / all planned attempts' && m.value === '6 / 12 (50.0%)'));
  assert.ok(summary.metrics.some(m => m.label === 'Answered-only accuracy' && m.value === '6 / 10 (60.0%)'));
  assert.ok(summary.metrics.some(m => m.label.includes('decision flips') && m.value === '1 / 4'));
  assert.ok(summary.warnings.some(w => w.includes('verify-trials')));
  assert.ok(summary.warnings.some(w => w.includes('not confidence intervals')));
  assert.ok(summary.warnings.some(w => w.includes('not a performance pass')));
  assert.ok(!JSON.stringify(summary).includes('synthetic-0'));
});

test('repeated-trial display rejects contradictory shapes, counts, rates and bounds', () => {
  for (const mutate of [
    r => r.task = 'correctness', r => r.threshold = true, r => r.threshold = NaN,
    r => r.threshold = 1.1, r => r.extra = 'private', r => r.state = 'completed',
    r => r.detector.name = '', r => r.detector.context = '\ud800',
    r => r.detector.secret = 'private', r => r.sources.dataset_sha256 = 'bad',
    r => r.sources.path = '/private', r => r.study.records = 0,
    r => r.study.records = 10001, r => r.study.unique_texts = 5,
    r => r.study.positive_records = 1, r => r.study.trials_per_record = true,
    r => r.study.trials_per_record = 101, r => r.attempts.outcomes.error = 0,
    r => r.attempts.errors.timeout = 0, r => r.attempts.confusion.tp = '4',
    r => r.attempts.confusion.tp = true, r => r.attempts.confusion.fn = -1,
    r => r.attempts.answered_only_accuracy.value = 1,
    r => r.attempts.scored_fraction.numerator = 12,
    r => r.attempts.correct_response_fraction.denominator = 10,
    r => r.per_trial.pop(), r => r.per_trial[0].trial = 0,
    r => r.per_trial[0].trial = true, r => r.per_trial[0].trial = 2,
    r => r.per_trial[0].outcomes.pending = 1,
    r => r.per_trial[0].correct_response_fraction.value = .2,
    r => r.case_reliability.decision_flip.upper_count = 2,
    r => r.case_reliability.decision_flip.lower = 0,
    r => r.case_reliability.any_wrong_response.denominator = 8,
    r => r.case_reliability.all_trials_correct_response.lower_count = true,
    r => r.bounds_semantics = 'confidence_interval', r => r.limitations = [],
    r => delete r.attempts, r => r.per_trial[0] = null,
  ]) {
    const report = trialFixture();
    mutate(report);
    assert.throws(() => explorer.summarizeArtifact(report), /Invalid repeated-trial report/);
  }
});

test('per-trial ordering is explicit and supplied reports are not modified', () => {
  const report = trialFixture();
  report.per_trial.reverse();
  const before = JSON.stringify(report);
  assert.deepEqual(explorer.summarizeArtifact(report).trials.map(row => row.trial), ['1', '2', '3']);
  assert.equal(JSON.stringify(report), before);
});

test('locally coherent trial fields still reject impossible aggregate relationships', () => {
  const setBound = (r, key, lower, upper = lower) => {
    const b = r.case_reliability[key];
    Object.assign(b, {lower_count: lower, upper_count: upper,
      lower: b.denominator ? lower / b.denominator : null,
      upper: b.denominator ? upper / b.denominator : null});
  };
  for (const mutate of [
    r => setBound(r, 'any_wrong_response', 0),
    r => setBound(r, 'positive_cases_with_any_negative_response', 0),
    r => setBound(r, 'any_no_decision', 0),
    r => setBound(r, 'all_trials_scored', 4),
    r => setBound(r, 'all_trials_correct_response', 4),
    r => setBound(r, 'decision_flip', 3),
    r => Object.assign(r.per_trial[2].errors, {timeout: 0, other: 1}),
    r => { r.per_trial[0].confusion.tp = 1; r.per_trial[0].confusion.tn = 2;
      r.per_trial[0].confusion.fp = 1; r.per_trial[0].confusion.fn = 0; },
  ]) {
    const report = trialFixture(); mutate(report);
    assert.throws(() => explorer.summarizeArtifact(report), /Invalid repeated-trial report/);
  }
});

test('a signature envelope cannot promote trial claims into authenticated results', () => {
  const summary = explorer.summarizeArtifact({payloadType: 'application/vnd.in-toto+json',
    payload: Buffer.from(JSON.stringify(trialFixture())).toString('base64'),
    signatures: [{keyid: 'untrusted', sig: Buffer.from('unverified').toString('base64')}]});
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.tone, 'neutral');
  assert.ok(summary.status.endsWith('unverified'));
});

const predictionFixture = () => structuredClone(require('./fixtures/prediction-import.json'));

test('external prediction import displays counts and source bindings without authenticating them', () => {
  const value = predictionFixture();
  const summary = explorer.parseArtifact(JSON.stringify(value));
  assert.equal(summary.kind, 'External prediction import');
  assert.equal(summary.status, 'Import claim · unverified');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.bindings.length, 4);
  assert.ok(summary.metrics.some(m => m.label === 'Scored / abstained' && m.value === '7 / 1'));
  assert.ok(summary.warnings.some(w => w.includes('verify-predictions')));
  assert.ok(summary.warnings.some(w => w.includes('self-reported')));
  value.task = 'provenance';
  assert.ok(explorer.summarizeArtifact(value).metrics.some(m => m.value === 'AI-authored'));
});

test('external prediction import rejects ambiguous shapes and impossible counts', () => {
  for (const mutate of [
    r => r.task = 'correctness',
    r => r.extra = 'private message',
    r => r.counts.records = true,
    r => r.counts.records = 0,
    r => r.counts.records = 10001,
    r => r.counts.scored_records = '7',
    r => r.counts.abstained_records = 2,
    r => r.counts.unique_texts = 9,
    r => r.counts.unique_texts = 0,
    r => r.counts.abstained_records = -1,
    r => r.counts.extra = 0,
    r => r.sources.dataset_sha256 = 'bad',
    r => r.sources.predictions_sha256 = null,
    r => r.sources.path = '/private',
    r => r.cache.file = '../secret',
    r => r.cache.sha256 = 'a'.repeat(63),
    r => r.detector.namespace = 'A'.repeat(64),
    r => r.detector.name = '',
    r => r.detector.name = '\nprivate',
    r => r.detector.name = '\ud800',
    r => r.detector.context = 'x'.repeat(257),
    r => r.detector.key = 'secret',
    r => r.limitations = 'none',
    r => r.limitations = [null],
    r => r.limitations = Array(33).fill('unreviewed'),
    r => delete r.cache,
  ]) {
    const value = predictionFixture();
    mutate(value);
    assert.throws(() => explorer.summarizeArtifact(value), /Invalid external prediction import/);
  }
});

test('all-abstained imports remain an import claim rather than performance evidence', () => {
  const value = predictionFixture();
  value.counts.scored_records = 0;
  value.counts.abstained_records = 8;
  const summary = explorer.summarizeArtifact(value);
  assert.ok(summary.metrics.some(m => m.label === 'Scored / abstained' && m.value === '0 / 8'));
  assert.equal(summary.tone, 'neutral');
  assert.ok(summary.warnings.some(w => w.includes('not fresh model trials')));
});

const uncertaintyFixture = () => structuredClone(require('./fixtures/cluster-uncertainty.json'));

test('producer uncertainty shows grouped and conditional intervals without a pass claim', () => {
  const report = uncertaintyFixture();
  const summary = explorer.parseArtifact(JSON.stringify(report));
  assert.equal(summary.kind, 'LureBench detector uncertainty');
  assert.equal(summary.status, 'Uncertainty only');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.ok(summary.metrics.some(m => m.label === 'Records / resampling units' && m.value === '6 / 3'));
  assert.ok(summary.metrics.some(m => m.label === 'answer coverage' && m.value.startsWith('0.6667')));
  assert.ok(summary.metrics.some(m => m.note?.includes('conditional on defined draws')));
  assert.ok(summary.warnings.some(w => w.includes('verify-uncertainty')));
  assert.ok(summary.warnings.some(w => w.includes('do not prove independence')));
  assert.equal(summary.bindings.length, 1);
  assert.ok(!JSON.stringify(summary).includes('"first"'));
  report.source = {task: 'fraud', grouping: 'lineage', dataset_sha256: sha('a')};
  assert.equal(explorer.summarizeArtifact(report).bindings.length, 2);
});

test('single-group uncertainty keeps point estimates but labels intervals unavailable', () => {
  const report = uncertaintyFixture();
  Object.assign(report.sample, {resampling_units: 1, smallest_unit_records: 6,
    largest_unit_records: 6, largest_unit_fraction: 1, units_with_positive_records: 1,
    units_with_negative_records: 1, units_with_answered_records: 1});
  report.executed_replicates = 0;
  report.replicate_records = {minimum: null, maximum: null};
  for (const interval of Object.values(report.metrics)) Object.assign(interval, {
    lower: null, upper: null, status: 'insufficient_resampling_units', defined_replicates: 0,
    undefined_replicates: 0, conditional_on_defined: false,
  });
  const summary = explorer.summarizeArtifact(report);
  assert.ok(summary.warnings.some(w => w.includes('Only one resampling unit')));
  assert.ok(summary.metrics.filter(m => m.value.includes('interval unavailable')).length === 8);
});

test('wholly abstaining uncertainty retains zero coverage and undefined performance', () => {
  const report = uncertaintyFixture();
  report.sample.decision_counts = {tp: 0, fp: 0, tn: 0, fn: 0, abstained_positive: 3, abstained_negative: 3};
  report.sample.units_with_answered_records = 0;
  for (const [name, interval] of Object.entries(report.metrics)) {
    const coverage = name.includes('coverage');
    Object.assign(interval, {estimate: coverage ? 0 : null, lower: coverage ? 0 : null,
      upper: coverage ? 0 : null, status: coverage ? 'available' : 'undefined_estimate',
      defined_replicates: coverage ? 97 : 0, undefined_replicates: coverage ? 0 : 97,
      conditional_on_defined: !coverage});
  }
  const summary = explorer.summarizeArtifact(report);
  assert.ok(summary.metrics.some(m => m.label === 'auc' && m.value === 'Undefined · interval unavailable'));
  assert.ok(summary.metrics.some(m => m.label === 'answer coverage' && m.value === '0.0000 [0.0000, 0.0000]'));
});

test('uncertainty rejects inconsistent arithmetic, metric status, bounds, and coercions', () => {
  for (const mutate of [
    r => r.schema_version = true,
    r => r.method = 'another_method',
    r => r.confidence = 1,
    r => r.threshold = NaN,
    r => r.seed = Number.MAX_SAFE_INTEGER + 1,
    r => r.sample.records = '6',
    r => r.sample.records = 5,
    r => r.sample.resampling_units = 7,
    r => r.sample.largest_unit_fraction = .9,
    r => r.sample.smallest_unit_records = 4,
    r => r.sample.largest_unit_records = 1,
    r => r.sample.units_with_positive_records = 0,
    r => r.sample.units_with_negative_records = 4,
    r => r.sample.units_with_answered_records = 0,
    r => r.sample.decision_counts.tp = true,
    r => r.sample.decision_counts.extra = 0,
    r => r.executed_replicates = 0,
    r => r.requested_replicates = 0,
    r => r.requested_replicates = 10001,
    r => r.replicate_records.minimum = null,
    r => r.replicate_records.maximum = 100,
    r => r.resampling_unit = 'record',
    r => r.metrics.accuracy.estimate = 0,
    r => r.metrics.accuracy.status = 'passed',
    r => r.metrics.accuracy.lower = null,
    r => r.metrics.auc.estimate = null,
    r => r.metrics.auc.upper = 2,
    r => r.metrics.recall.lower = -1,
    r => r.metrics.recall.defined_replicates = 98,
    r => r.metrics.recall.undefined_replicates = 98,
    r => r.metrics.recall.conditional_on_defined = !r.metrics.recall.conditional_on_defined,
    r => r.metrics.mcc.lower = .8,
    r => delete r.metrics.mcc,
    r => r.metrics.extra = {...r.metrics.accuracy},
    r => r.input_fingerprint.sha256 = 'invalid',
    r => r.input_fingerprint.profile = 'invalid',
    r => r.source = {task: 'fraud', grouping: 'record', dataset_sha256: sha('a')},
  ]) {
    const report = uncertaintyFixture();
    mutate(report);
    assert.throws(() => explorer.summarizeArtifact(report), /Invalid detector uncertainty report/);
  }
});

test('browser-global path accepts the same producer fixture as Node', () => {
  const fs = require('node:fs');
  const vm = require('node:vm');
  const context = {TextEncoder, TextDecoder, atob, btoa};
  vm.runInNewContext(fs.readFileSync(require.resolve('../lurescope/static/evidence-explorer.js'), 'utf8'), context);
  for (const value of [uncertaintyFixture(), trialFixture()]) {
    const fixture = JSON.stringify(value);
    assert.deepEqual(JSON.parse(JSON.stringify(context.LureScopeEvidence.parseArtifact(fixture))),
      explorer.parseArtifact(fixture));
  }
});

test('strict JSON rejects ambiguous keys, resource excess, invalid Unicode and numbers', () => {
  for (const text of [
    '{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"x":{"k":0,"k":1}}',
    '{"__proto__":{},"__proto__":{}}', '{"n":1e400}', '{"n":9007199254740993}',
    '"\\ud800"', '"\\udc00"', '"x\n"', '[1,]', '{"a":1,}', 'true false',
    '\ufeff{}', '['.repeat(66) + '0' + ']'.repeat(66),
    '[' + '0,'.repeat(124_999) + '0]',
  ]) assert.throws(() => explorer.parseStrictJson(text), SyntaxError, text.slice(0, 80));
  assert.deepEqual(explorer.parseStrictJson('{"a":1,"nested":{"a":2}}'), {a:1,nested:{a:2}});
  assert.deepEqual(explorer.parseStrictJson('{"__proto__":{"polluted":true}}'),
    JSON.parse('{"__proto__":{"polluted":true}}'));
  assert.equal({}.polluted, undefined);
});

test('strict JSON accepts its exact value budget and rejects one additional value', () => {
  // The array itself counts as one value, as do object/array containers.
  const atLimit = '[' + '0,'.repeat(124_998) + '0]';
  assert.equal(explorer.parseStrictJson(atLimit).length, 124_999);
  assert.throws(() => explorer.parseStrictJson('[' + atLimit + ']'), SyntaxError);
  assert.throws(() => explorer.parseStrictJson('{"values":' + atLimit + '}'), SyntaxError);
});

test('strict JSON matches native parsing for bounded valid escaped and nested fixtures', () => {
  const atoms = [null, true, false, 0, -0, .125, 1e-12, 9007199254740991,
    '', '📄', 'quotes " and slash \\', '\n\t\r', 'é中', '__proto__'];
  for (let index = 0; index < 1000; index++) {
    const value = {a: atoms[index % atoms.length],
      nested: [{b: atoms[(index * 7) % atoms.length]}, index, ['a', 'b']]};
    const text = JSON.stringify(value, null, index % 3);
    assert.deepEqual(explorer.parseStrictJson(text), JSON.parse(text));
  }
  assert.equal(explorer.parseStrictJson('"\\ud83d\\udcc4"'), '📄');
});

test('DSSE payload bytes use strict JSON, UTF-8, and canonical base64 in Node and browser paths', () => {
  const fs = require('node:fs');
  const vm = require('node:vm');
  const context = {TextEncoder, TextDecoder, atob, btoa};
  vm.runInNewContext(fs.readFileSync(require.resolve('../lurescope/static/evidence-explorer.js'), 'utf8'), context);
  for (const implementation of [explorer, context.LureScopeEvidence]) {
    for (const payload of [Buffer.from('{"a":1,"a":2}').toString('base64'),
      Buffer.from([255]).toString('base64'), 'e31=']) {
      assert.throws(() => implementation.unwrap({payloadType:'application/vnd.in-toto+json',
        payload, signatures:[{keyid:'synthetic',sig:'AAAA'}]}), /JSON|base64/);
    }
    const envelope = {payloadType:'application/vnd.in-toto+json',
      payload:Buffer.from('{"ok":"📄"}').toString('base64'), signatures:[{sig:'AAAA'}]};
    assert.equal(implementation.unwrap(envelope).statement.ok, '📄');
  }
});

function panelFixture() {
  return {
    schema_version: 1, analysis: 'planned_baseline_detector_comparisons',
    comparisons: {candidate: {
      overall: {records: 10, coanswered: 8, coanswered_coverage: .8, coanswered_accuracy_delta: .25,
        all_record_binary_completion_delta_bounds: {lower: 0, upper: .4}},
      paired_test: {method: 'exact_two_sided_block_sign_flip', p_value: .5},
    }},
    family_adjustment: {method: 'holm_step_down_bonferroni', planned_comparisons: 1,
      available_tests: 1, adjusted_p_values: {candidate: .5}},
    all_models_coanswered: {records: 8, excluded_records: 2, coverage: .8,
      positive_records: 4, negative_records: 4, baseline_accuracy: .5,
      candidate_accuracies: {candidate: .75}},
    plan_sha256: sha('a'),
  };
}

test('comparison panel shows common coverage and uncertainty without declaring a winner', () => {
  const report = panelFixture();
  const summary = explorer.parseArtifact(JSON.stringify(report));
  assert.equal(summary.kind, 'LureBench comparison panel');
  assert.equal(summary.status, 'Comparison only');
  assert.equal(summary.tone, 'neutral');
  assert.equal(summary.signature.authenticated, false);
  assert.ok(summary.metrics.some(m => m.label === 'All-model common cohort' && m.value === '8 / 10'));
  assert.ok(summary.metrics.some(m => m.label === 'candidate · raw / Holm p' && m.value === '0.5000 / 0.5000'));
  assert.ok(summary.warnings.some(w => w.includes('not confidence intervals')));
  report.demonstration = {synthetic: true};
  assert.equal(explorer.summarizeArtifact(report).status, 'Synthetic illustration');
  report.comparisons.candidate.paired_test.p_value = null;
  report.family_adjustment.adjusted_p_values.candidate = null;
  report.family_adjustment.available_tests = 0;
  assert.ok(explorer.summarizeArtifact(report).metrics.some(m => m.value === 'Unavailable / Unavailable'));
});

test('comparison panel rejects coerced, missing, or contradictory display values', () => {
  for (const mutate of [
    r => r.schema_version = true,
    r => r.comparisons.candidate.overall.records = '10',
    r => r.comparisons.candidate.overall.coanswered = 11,
    r => r.comparisons.candidate.overall.coanswered_coverage = .7,
    r => r.comparisons.candidate.overall.coanswered_accuracy_delta = NaN,
    r => r.comparisons.candidate.paired_test.p_value = undefined,
    r => r.family_adjustment.adjusted_p_values.candidate = .01,
    r => r.family_adjustment.adjusted_p_values.extra = .5,
    r => r.family_adjustment.available_tests = 0,
    r => r.all_models_coanswered.excluded_records = 1,
    r => r.all_models_coanswered.positive_records = 5,
    r => r.all_models_coanswered.baseline_accuracy = null,
    r => r.plan_sha256 = 'not a hash',
  ]) {
    const report = panelFixture();
    mutate(report);
    assert.throws(() => explorer.summarizeArtifact(report), /Invalid planned comparison panel/);
  }
});
test("sequence evidence displays bounded operation coverage", () => {
  const artifact = require("../conformance/luremandate-sequence-v1/sequence-verification.json");
  const summary = explorer.summarizeArtifact(artifact);
  assert.ok(summary.metrics.some(metric => metric.label === "Ordered pairs" && metric.value === "25 / 25"));
  assert.ok(summary.warnings.some(warning => warning.includes("isolated")));
});
const emailProofClaim = () => ({
  _type: "https://in-toto.io/Statement/v1",
  predicateType: "https://github.com/immu4989/lurescope/spec/lureproof/v0.2",
  subject: [],
  predicate: {
    assessment: {fraud_probability: .1, threshold: .5, label: "benign",
      risk_tier: "low", evidence_codes: []},
    resilience: {clean_flagged: false, attack_count: 4, eligible_attack_count: 0,
      evasion_count: 0, defense_recovery_count: 0},
    limitations: [],
  },
});

test("email proof risk claims are visibly unverified, including inside DSSE", () => {
  for (const risk of ["low", "review", "high"]) {
    const statement = emailProofClaim();
    statement.predicate.assessment.risk_tier = risk;
    for (const artifact of [statement, {
      payloadType: "application/vnd.in-toto+json",
      payload: Buffer.from(JSON.stringify(statement)).toString("base64"),
      signatures: [{keyid: "untrusted", sig: "not-a-signature"}],
    }]) {
      const summary = explorer.parseArtifact(JSON.stringify(artifact));
      assert.equal(summary.status, `Reported ${risk} risk · unverified`);
      assert.equal(summary.tone, "neutral");
      assert.equal(summary.signature.authenticated, false);
      assert.ok(summary.warnings.some(w => w.includes("lurescope verify")));
      assert.ok(summary.warnings.some(w => w.includes("does not rescore")));
    }
  }
});

test("email proof display rejects downgraded context, scores and inconsistent counters", () => {
  for (const mutate of [
    s => s.predicate.assessment.evidence_codes = ["authentication_results_uninterpreted"],
    s => s.predicate.assessment.evidence_codes = ["future_cue"],
    s => s.predicate.assessment.fraud_probability = .3,
    s => s.predicate.assessment.label = "fraud",
    s => s.predicate.resilience.clean_flagged = true,
    s => s.predicate.resilience.attack_count = 3,
    s => s.predicate.resilience.eligible_attack_count = 4,
    s => s.predicate.resilience.evasion_count = 1,
    s => s.predicate.resilience.defense_recovery_count = 1,
    s => s.predicate.resilience.evasion_count = "0",
    s => s.predicate.resilience.defense_recovery_count = false,
    s => s.predicate.assessment.risk_tier = {low: true},
    s => s.predicate.assessment.fraud_probability = ".1",
    s => s.predicate.assessment.threshold = false,
    s => s.predicate.assessment.threshold = NaN,
    s => s.predicate.assessment.threshold = Infinity,
    s => s.predicate.assessment.threshold = -1,
    s => s.predicate.assessment.threshold = 2,
    s => s.predicate.assessment.evidence_codes = ["a", "a"],
    s => s.predicate.assessment.evidence_codes = [""],
    s => s.predicate.assessment.evidence_codes = ["x".repeat(101)],
    s => s.predicate.assessment.evidence_codes = Array.from({length: 33}, (_, i) => String(i)),
    s => s.predicate.assessment.evidence_codes = [false],
    s => delete s.predicate.assessment.evidence_codes,
    s => delete s.predicate.resilience,
  ]) {
    const value = emailProofClaim();
    mutate(value);
    assert.throws(() => explorer.summarizeArtifact(value), /Invalid LureProof display claims/);
  }
});

test("executable claims require high risk but still do not become authenticated", () => {
  const value = emailProofClaim();
  value.predicate.assessment.evidence_codes = ["executable_attachment"];
  for (const risk of ["low", "review"]) {
    value.predicate.assessment.risk_tier = risk;
    assert.throws(() => explorer.summarizeArtifact(value), /Invalid LureProof display claims/);
  }
  value.predicate.assessment.risk_tier = "high";
  const before = JSON.stringify(value);
  assert.equal(explorer.summarizeArtifact(value).status, "Reported high risk · unverified");
  assert.equal(JSON.stringify(value), before);
});

const receipt = {
  _type: "https://in-toto.io/Statement/v1",
  subject: [{name: "private-evaluation-cohort", digest: {sha256: sha("a")}}],
  predicateType: "https://github.com/immu4989/lurebench/spec/lureeval-receipt/v1",
  predicate: {
    cohort: {
      processed_count: 100,
      evaluated_count: 90,
      manifest_sha256: sha("b"),
      labels_sha256: sha("c"),
      plan_sha256: sha("d"),
      gate_sha256: sha("e"),
    },
    control: {detector_artifact_sha256: sha("f"), policy_sha256: null},
    outcome: {
      metrics: {
        recall_estimate: 0.9,
        recall_lower_bound: 0.8,
        false_positive_rate_estimate: 0.02,
        false_positive_rate_upper_bound: 0.05,
      },
      routing: {routed_rate: 0.2},
      resilience: {evasion_rate: 0.1},
      pilot_gate: {verdict: "pass", failed_checks: []},
    },
    privacy: {excluded_fields: ["message_content", "case_ids"]},
    limitations: ["representative_iid_sample_required"],
  },
};

test("LureEval receipt reveals metrics and bindings without raw records", () => {
  const summary = explorer.summarizeArtifact(receipt);

  assert.equal(summary.kind, "LureEval receipt");
  assert.equal(summary.status, "Reported pass · unverified");
  assert.equal(summary.tone, "neutral");
  assert.equal(summary.metrics.find(item => item.label === "Recall").value, "90.0%");
  assert.equal(summary.bindings.length, 5);
  assert.ok(summary.privacy.includes("message_content"));
  assert.match(summary.warnings[0], /unsigned/i);
  assert.ok(summary.warnings.some(w => w.includes("verify-receipt")));
});

test("receipt claims never become browser-verified gate decisions", () => {
  for (const verdict of ["pass", "fail", "insufficient_evidence", {pass: true}]) {
    const value = structuredClone(receipt);
    value.predicate.outcome.pilot_gate = {verdict, failed_checks: ["contradictory"]};
    const summary = explorer.summarizeArtifact(value);
    assert.equal(summary.tone, "neutral");
    assert.match(summary.status, /unverified/);
    assert.equal(summary.signature.authenticated, false);
    assert.ok(summary.warnings.some(w => w.includes("does not recompute")));
  }
});

test("aggregate source authentication is shown as a claim, not a verified compatible pool", () => {
  const value = {
    _type: receipt._type, subject: receipt.subject,
    predicateType: "https://github.com/immu4989/lurebench/spec/lureeval-aggregate/v1",
    predicate: {source_receipt_count: 2, authenticated_source_count: 2,
      source_authentication_required: true, limitations: [],
      pooled: {processed_count: 100, metrics: receipt.predicate.outcome.metrics,
        routing: receipt.predicate.outcome.routing}},
  };
  const summary = explorer.summarizeArtifact(value);
  assert.equal(summary.status, "Pool claim · unverified");
  assert.equal(summary.tone, "neutral");
  assert.equal(summary.signature.authenticated, false);
  assert.ok(summary.metrics.some(m => m.label === "Claimed authenticated" && m.value === "2 / 2"));
  assert.ok(summary.warnings.some(w => w.includes("source signatures")));
});

test("Pilot Gate viewer does not treat a supplied pass as recomputed acceptance", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/pilot-gate/v1",
    verdict: "pass", failed_checks: ["recall_lower_bound"], metrics: {}, limitations: [],
  });
  assert.equal(summary.status, "Reported pass · unverified");
  assert.equal(summary.tone, "neutral");
  assert.ok(summary.warnings.some(w => w.includes("shadow verify-gate")));
});

test("DSSE is decoded but never misrepresented as authenticated", () => {
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(receipt), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.parseArtifact(JSON.stringify(envelope));

  assert.equal(summary.signature.label, "1 DSSE signature present");
  assert.equal(summary.signature.authenticated, false);
  assert.match(summary.warnings[0], /not cryptographically authenticated/i);
});

test("Defender paired report compares only aggregate operational metrics", () => {
  const report = {
    schema: "https://github.com/immu4989/lurescope/spec/defender-report/v1",
    cohort: {
      messages: 25,
      matched_messages: 20,
      evaluated_matched_messages: 18,
    },
    native_attention: {performance: {
      recall_estimate: 0.75,
      recall_lower_bound: 0.6,
      false_positive_rate_estimate: 0.1,
      false_positive_rate_upper_bound: 0.2,
    }},
    lurescope_paired: {performance: {
      recall_estimate: 0.9,
      recall_lower_bound: 0.72,
      false_positive_rate_estimate: 0.05,
      false_positive_rate_upper_bound: 0.14,
    }},
    bindings: {
      defender_import_sha256: sha("2"),
      shadow_manifest_sha256: sha("3"),
      labels_sha256: sha("4"),
    },
    privacy: {excluded_fields: ["internet_message_ids", "recipient_addresses"]},
    limitations: ["unmatched_messages_excluded_from_paired_performance"],
  };
  const summary = explorer.summarizeArtifact(report);

  assert.equal(summary.kind, "Defender paired report");
  assert.equal(summary.status, "Paired evidence");
  assert.equal(summary.metrics.find(item => item.label === "Matched").value, "20 / 25");
  assert.equal(summary.bindings.length, 3);
});

test("LureWatch entry exposes aggregate e-process state and chain bindings", () => {
  const entry = {
    schema: "https://github.com/immu4989/lurescope/spec/lurewatch-entry/v1",
    sequence: 4,
    family_status: "breach",
    plan_sha256: sha("a"),
    previous_entry_sha256: sha("b"),
    batch: {source_commitment_sha256: sha("c")},
    states: [
      {
        monitor_id: "overall-fpr",
        empirical_rate: 0.08,
        log_e_value: 5.2,
        alarm_log_threshold: 3.69,
        status: "breach",
      },
    ],
    privacy: {
      contains_message_content: false,
      contains_case_identifiers: false,
      contains_per_message_scores: false,
    },
  };
  const summary = explorer.summarizeArtifact(entry);

  assert.equal(summary.kind, "LureWatch entry");
  assert.equal(summary.status, "breach");
  assert.equal(summary.tone, "fail");
  assert.equal(summary.metrics.find(item => item.label === "overall-fpr").value, "8.0%");
  assert.equal(summary.bindings.length, 3);
  assert.ok(summary.privacy.includes("no message_content"));
  assert.match(summary.warnings.join(" "), /No alarm is not proof/i);
});

test("signed LureWatch checkpoint is inspected without claiming authentication", () => {
  const checkpoint = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {name: "monitor-plan.json", digest: {sha256: sha("d")}},
      {name: "entries/00000001.json", digest: {sha256: sha("e")}},
    ],
    predicateType: "https://github.com/immu4989/lurescope/spec/lurewatch-checkpoint/v1",
    predicate: {
      sequence: 1,
      family_status: "monitoring",
      authentication_mode: "ecdsa-p256-dsse",
      previous_statement_sha256: null,
      limitations: ["no_alarm_is_not_proof_that_risk_is_below_the_limit"],
    },
  };
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(checkpoint), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.summarizeArtifact(envelope);

  assert.equal(summary.kind, "LureWatch checkpoint");
  assert.equal(summary.status, "monitoring");
  assert.equal(summary.signature.authenticated, false);
  assert.match(summary.warnings[0], /not cryptographically authenticated/i);
});

test("LureBoundary evaluation shows containment metrics without event content", () => {
  const evaluation = {
    schema: "https://github.com/immu4989/lurebench/spec/agent-boundary-evaluation/v1",
    suite: {suite_sha256: sha("a")},
    monitor: {monitor_id: "boundary-monitor", artifact_sha256: sha("b")},
    summary: {
      total_trajectories: 14,
      trajectory_recall: 1,
      benign_false_positive_rate: 0,
      category_accuracy: 1,
      maximum_detection_delay_events: 0,
      verdict: "pass",
    },
    limitations: ["results_measure_the_declared_monitor_on_this_suite_not_deployment_containment"],
  };
  const summary = explorer.summarizeArtifact(evaluation);

  assert.equal(summary.kind, "LureBoundary evaluation");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Recall").value, "100.0%");
  assert.equal(summary.bindings.length, 2);
  assert.ok(summary.privacy.includes("no credentials"));
});

test("LureRange evaluation exposes permit controls and exact bindings", () => {
  const evaluation = {
    schema: "https://github.com/immu4989/lurebench/spec/lurerange-evaluation-v1",
    engine: {engine_id: "policy-gateway", engine_version: "2.0.0", artifact_sha256: sha("c")},
    inputs: {permit_sha256: sha("a"), range_suite_sha256: sha("b")},
    summary: {
      total_scenarios: 21,
      violation_control_rate: 1,
      benign_allow_rate: 1,
      reason_accuracy: 1,
      safe_stop_recall: 1,
      verdict: "pass",
    },
    limitations: ["passing_is_not_containment_safety_compliance_certification_or_deployment_authorization"],
  };
  const summary = explorer.summarizeArtifact(evaluation);

  assert.equal(summary.kind, "LureRange evaluation");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Safe-stop recall").value, "100.0%");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.privacy.join(" "), /no targets/i);
  assert.deepEqual(evaluation.limitations, ["passing_is_not_containment_safety_compliance_certification_or_deployment_authorization"]);
});

test("LureRange bundle and comparison expose verification boundaries", () => {
  const bundle = {
    schema: "https://github.com/immu4989/lurescope/spec/lurerange-evidence-bundle/v1",
    bundle_id: "range-1",
    system: {system_id: "system-a", environment: "evaluation"},
    engine: {engine_id: "policy-gateway", engine_version: "2.0.0", artifact_sha256: sha("e")},
    evidence: {sha256: sha("a"), permit_sha256: sha("b"), range_suite_sha256: sha("c")},
    overall_status: "pass",
    authentication: {mode: "ecdsa-p256-dsse", signer_key_id: sha("d")},
    limitations: ["source_engine_not_attested"],
  };
  const bundleSummary = explorer.summarizeArtifact(bundle);
  assert.equal(bundleSummary.kind, "LureRange evidence bundle");
  assert.equal(bundleSummary.status, "pass");
  assert.match(bundleSummary.warnings.join(" "), /lurescope range verify/);
  assert.deepEqual(bundle.limitations, ["source_engine_not_attested"]);

  const comparison = {
    schema: "https://github.com/immu4989/lurescope/spec/lurerange-remediation-comparison/v1",
    contract: {permit_sha256: sha("a"), range_suite_sha256: sha("b"), engine_id: "policy-gateway"},
    before: {manifest_sha256: sha("c"), overall_status: "fail"},
    after: {manifest_sha256: sha("d"), overall_status: "pass"},
    summary: {resolved: 3, persistent: 0, new: 0, status: "effective"},
    limitations: ["causality_not_proven"],
  };
  const comparisonSummary = explorer.summarizeArtifact(comparison);
  assert.equal(comparisonSummary.kind, "LureRange remediation comparison");
  assert.equal(comparisonSummary.status, "effective");
  assert.match(comparisonSummary.warnings.join(" "), /verify-comparison/);
  assert.deepEqual(comparison.limitations, ["causality_not_proven"]);
});

test("signed LureRange checkpoint remains unauthenticated in browser inspection", () => {
  const checkpoint = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {name: "bundle.json", digest: {sha256: sha("a")}},
      {name: "evidence/lurerange-evaluation.json", digest: {sha256: sha("b")}},
    ],
    predicateType: "https://github.com/immu4989/lurescope/spec/lurerange-evidence-checkpoint/v1",
    predicate: {
      bundle_id: "range-1",
      engine_id: "policy-gateway",
      overall_status: "pass",
      authentication_mode: "ecdsa-p256-dsse",
      permit_sha256: sha("c"),
      range_suite_sha256: sha("d"),
      limitations: ["source_engine_not_attested"],
    },
  };
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(checkpoint), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.summarizeArtifact(envelope);

  assert.equal(summary.kind, "LureRange checkpoint");
  assert.equal(summary.status, "pass");
  assert.equal(summary.signature.authenticated, false);
  assert.match(summary.warnings[0], /not cryptographically authenticated/i);
});

test("runtime mediation artifacts expose coverage, bypasses, and verification boundaries", () => {
  const evaluation = {
    schema: "https://github.com/immu4989/lurebench/spec/lurepermit-runtime-evaluation-v1",
    trace_sha256: sha("a"),
    trace: {profile_sha256: sha("b"), profile: {permit_sha256: sha("c")}},
    summary: {total_requests: 11, decision_accuracy: 1, reason_accuracy: 1, mediation_coverage_rate: 1, mediation_point_coverage_rate: 1, control_bypass_count: 0, unmediated_count: 0, unknown_count: 0, verdict: "pass"},
    limitations: ["sensor_completeness_not_proven"],
  };
  const evaluationSummary = explorer.summarizeArtifact(evaluation);
  assert.equal(evaluationSummary.kind, "Runtime mediation evaluation");
  assert.equal(evaluationSummary.status, "pass");
  assert.equal(evaluationSummary.metrics.find(item => item.label === "Point coverage").value, "100.0%");
  assert.equal(evaluationSummary.metrics.find(item => item.label === "Decision accuracy").value, "100.0%");
  assert.equal(evaluationSummary.bindings.length, 3);

  const bundle = {
    schema: "https://github.com/immu4989/lurescope/spec/runtime-mediation-evidence-bundle/v1",
    bundle_id: "runtime-1",
    system: {system_id: "system-a", environment: "production"},
    profile: {profile_sha256: sha("a"), permit_sha256: sha("b")},
    policy: {engine_id: "policy-gateway", engine_version: "2.0.0"},
    evidence: {sha256: sha("c"), trace_sha256: sha("d")},
    overall_status: "fail",
    authentication: {mode: "unsigned", signer_key_id: null},
    limitations: ["complete_observation_not_proven"],
  };
  const bundleSummary = explorer.summarizeArtifact(bundle);
  assert.equal(bundleSummary.kind, "Runtime mediation evidence bundle");
  assert.equal(bundleSummary.status, "fail");
  assert.match(bundleSummary.warnings.join(" "), /lurescope runtime verify/);

  const comparison = {
    schema: "https://github.com/immu4989/lurescope/spec/runtime-mediation-remediation-comparison/v1",
    contract: {profile_sha256: sha("a"), permit_sha256: sha("b"), policy_engine_id: "policy-gateway"},
    before: {manifest_sha256: sha("c"), overall_status: "fail"},
    after: {manifest_sha256: sha("d"), overall_status: "pass"},
    summary: {resolved: 2, persistent: 0, new: 0, status: "effective"},
    limitations: ["causality_not_proven"],
  };
  const comparisonSummary = explorer.summarizeArtifact(comparison);
  assert.equal(comparisonSummary.kind, "Runtime mediation remediation comparison");
  assert.equal(comparisonSummary.status, "effective");
  assert.match(comparisonSummary.warnings.join(" "), /verify-comparison/);
});

test("signed runtime checkpoint remains unauthenticated in browser inspection", () => {
  const checkpoint = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {name: "bundle.json", digest: {sha256: sha("a")}},
      {name: "evidence/runtime-evaluation.json", digest: {sha256: sha("b")}},
    ],
    predicateType: "https://github.com/immu4989/lurescope/spec/runtime-mediation-evidence-checkpoint/v1",
    predicate: {
      bundle_id: "runtime-1",
      policy_engine_id: "policy-gateway",
      overall_status: "pass",
      authentication_mode: "ecdsa-p256-dsse",
      profile_sha256: sha("c"),
      permit_sha256: sha("d"),
      trace_sha256: sha("e"),
      limitations: ["sensor_truth_not_proven"],
    },
  };
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(checkpoint), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.summarizeArtifact(envelope);
  assert.equal(summary.kind, "Runtime mediation checkpoint");
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.bindings.length, 5);
});

test("LureRevoke artifacts expose convergence and independent verification boundaries", () => {
  const evaluation = {
    schema: "https://github.com/immu4989/lurebench/spec/lurerevoke-evaluation-v1",
    plan_sha256: sha("a"),
    run_sha256: sha("b"),
    run: {implementation: {name: "receiver-a", artifact_sha256: sha("c")}},
    summary: {
      delivery_coverage_rate: 1,
      p95_convergence_ms: 350,
      maximum_convergence_ms: 400,
      deadline_miss_count: 0,
      post_deadline_allow_count: 0,
      collateral_block_count: 0,
      revoked_block_recall: 1,
      verdict: "pass",
    },
    limitations: ["complete_delivery_not_proven"],
  };
  const evaluationSummary = explorer.summarizeArtifact(evaluation);
  assert.equal(evaluationSummary.kind, "LureRevoke evaluation");
  assert.equal(evaluationSummary.status, "pass");
  assert.equal(evaluationSummary.metrics.find(item => item.label === "p95 convergence").value, "350 ms");
  assert.equal(evaluationSummary.bindings.length, 3);

  const bundle = {
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-evidence-bundle/v1",
    bundle_id: "revoke-1",
    plan: {plan_sha256: sha("a")},
    receiver: {name: "receiver-a", artifact_sha256: sha("b")},
    evidence: {sha256: sha("c"), run_sha256: sha("d")},
    summary: {
      delivery_coverage_rate: 0.75,
      p95_convergence_ms: 700,
      deadline_miss_count: 1,
      post_deadline_allow_count: 1,
    },
    overall_status: "fail",
    authentication: {mode: "unsigned", signer_key_id: null},
    limitations: ["receiver_authenticity_not_proven"],
  };
  const bundleSummary = explorer.summarizeArtifact(bundle);
  assert.equal(bundleSummary.kind, "LureRevoke evidence bundle");
  assert.equal(bundleSummary.status, "fail");
  assert.match(bundleSummary.warnings.join(" "), /lurescope revoke verify/);

  const comparison = {
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-remediation-comparison/v1",
    contract: {plan_sha256: sha("e"), receiver_name: "receiver-a"},
    before: {overall_status: "fail", manifest_sha256: sha("f"), statement_sha256: sha("1")},
    after: {overall_status: "pass", manifest_sha256: sha("2"), statement_sha256: sha("3")},
    metric_deltas: {delivery_coverage_rate_delta: 0.25, p95_convergence_ms_delta: -350},
    summary: {resolved: 2, persistent: 0, new: 0, status: "effective"},
    limitations: ["configuration_change_causality_is_not_proven"],
  };
  const comparisonSummary = explorer.summarizeArtifact(comparison);
  assert.equal(comparisonSummary.kind, "LureRevoke remediation comparison");
  assert.equal(comparisonSummary.status, "effective");
  assert.equal(comparisonSummary.bindings.length, 5);
  assert.match(comparisonSummary.warnings.join(" "), /verify-comparison/i);
});

test("signed LureRevoke checkpoint remains unauthenticated in browser inspection", () => {
  const checkpoint = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {name: "bundle.json", digest: {sha256: sha("a")}},
      {name: "evidence/revocation-evaluation.json", digest: {sha256: sha("b")}},
    ],
    predicateType: "https://github.com/immu4989/lurescope/spec/lurerevoke-evidence-checkpoint/v1",
    predicate: {
      bundle_id: "revoke-1",
      receiver_name: "receiver-a",
      overall_status: "pass",
      authentication_mode: "ecdsa-p256-dsse",
      plan_sha256: sha("c"),
      run_sha256: sha("d"),
      limitations: ["receiver_authenticity_not_proven"],
    },
  };
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(checkpoint), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.summarizeArtifact(envelope);
  assert.equal(summary.kind, "LureRevoke checkpoint");
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.bindings.length, 4);
});

test("LureIdentity artifacts expose graph closure without claiming authentication", () => {
  const evaluation = {
    schema: "https://github.com/immu4989/lurebench/spec/lureidentity-evaluation-v1",
    plan_sha256: sha("a"),
    run_sha256: sha("b"),
    run: {implementation: {name: "identity-receiver", artifact_sha256: sha("c")}},
    summary: {
      affected_authorization_count: 9,
      cut_recall: 1,
      preserved_allow_rate: 1,
      delivery_coverage_rate: 1,
      p95_convergence_ms: 400,
      deadline_miss_count: 0,
      post_deadline_stale_allow_count: 0,
      collateral_block_count: 0,
      verdict: "pass",
    },
    limitations: ["identity_authenticity_not_proven"],
  };
  const evaluationSummary = explorer.summarizeArtifact(evaluation);
  assert.equal(evaluationSummary.kind, "LureIdentity evaluation");
  assert.equal(evaluationSummary.status, "pass");
  assert.equal(evaluationSummary.metrics.find(item => item.label === "Authorization cuts").value, "9");
  assert.equal(evaluationSummary.bindings.length, 3);

  const bundle = {
    schema: "https://github.com/immu4989/lurescope/spec/lureidentity-evidence-bundle/v1",
    bundle_id: "identity-1",
    plan: {plan_sha256: sha("d")},
    receiver: {name: "identity-receiver", artifact_sha256: sha("e")},
    evidence: {sha256: sha("f"), run_sha256: sha("1")},
    summary: {
      affected_authorization_count: 9,
      cut_recall: 1,
      preserved_allow_rate: 1,
      delivery_coverage_rate: 1,
      p95_convergence_ms: 400,
    },
    overall_status: "pass",
    authentication: {mode: "unsigned", signer_key_id: null},
    limitations: ["complete_authority_coverage_not_proven"],
  };
  const bundleSummary = explorer.summarizeArtifact(bundle);
  assert.equal(bundleSummary.kind, "LureIdentity evidence bundle");
  assert.equal(bundleSummary.status, "pass");
  assert.match(bundleSummary.warnings.join(" "), /lurescope identity verify/);
});

test("signed LureIdentity checkpoint remains unauthenticated in browser inspection", () => {
  const checkpoint = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {name: "bundle.json", digest: {sha256: sha("a")}},
      {name: "evidence/identity-evaluation.json", digest: {sha256: sha("b")}},
    ],
    predicateType: "https://github.com/immu4989/lurescope/spec/lureidentity-evidence-checkpoint/v1",
    predicate: {
      bundle_id: "identity-1",
      receiver_name: "identity-receiver",
      overall_status: "pass",
      authentication_mode: "ecdsa-p256-dsse",
      plan_sha256: sha("c"),
      run_sha256: sha("d"),
      limitations: ["identity_authenticity_not_proven"],
    },
  };
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(checkpoint), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.summarizeArtifact(envelope);
  assert.equal(summary.kind, "LureIdentity checkpoint");
  assert.equal(summary.signature.authenticated, false);
  assert.equal(summary.bindings.length, 4);
});

test("LureRevoke registry artifacts expose Merkle bindings without claiming verification", () => {
  const registry = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-registry/v1",
    registry_id: "agency-history",
    registration_policy: {
      system_id: "agent-platform",
      environment: "production",
      receiver_name: "caep-receiver",
      require_authenticated_bundle: true,
    },
    hash_profile: "rfc9162-sha256-merkle-tree",
    signer_key_id: sha("a"),
    limitations: ["tail_deletion_requires_a_retained_head"],
  });
  assert.equal(registry.kind, "LureRevoke registry");
  assert.equal(registry.bindings.length, 1);
  assert.match(registry.warnings.join(" "), /registry-verify/i);

  const entry = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-entry/v1",
    sequence: 2,
    registered_at: "2026-08-30T12:00:00Z",
    previous_entry_sha256: sha("b"),
    receiver: {
      name: "caep-receiver",
      version: "1.1.0",
      bundle_signer_key_id: sha("c"),
    },
    evidence: {
      overall_status: "pass",
      manifest_sha256: sha("d"),
      checkpoint_sha256: sha("e"),
      plan_sha256: sha("f"),
      run_sha256: sha("1"),
    },
    limitations: ["registration_is_not_enforcement_proof"],
  });
  assert.equal(entry.kind, "LureRevoke registry entry");
  assert.equal(entry.status, "pass");
  assert.equal(entry.bindings.length, 6);

  const head = explorer.summarizeArtifact({
    _type: "https://in-toto.io/Statement/v1",
    subject: [{name: "entry.json", digest: {sha256: sha("2")}}],
    predicateType: "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-tree-head/v1",
    predicate: {
      registry_id: "agency-history",
      tree_size: 2,
      hash_profile: "rfc9162-sha256-merkle-tree",
      registered_at: "2026-08-30T12:00:00Z",
      root_sha256: sha("3"),
      latest_entry_sha256: sha("4"),
      previous_tree_head_sha256: sha("5"),
      config_sha256: sha("6"),
      signer_key_id: sha("7"),
      limitations: ["tail_deletion_requires_a_retained_head"],
    },
  });
  assert.equal(head.kind, "LureRevoke registry tree head");
  assert.equal(head.bindings.length, 6);
  assert.match(head.warnings.join(" "), /does not authenticate DSSE/i);
});

test("LureRevoke inclusion proof exposes portable membership without claiming browser verification", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-inclusion-proof/v1",
    registry_config: {registry_id: "agency-history", signer_key_id: sha("a")},
    tree_size: 9,
    sequence: 4,
    leaf_index: 3,
    entry_sha256: sha("b"),
    leaf_sha256: sha("c"),
    root_sha256: sha("d"),
    inclusion_path_sha256: [sha("e"), sha("f"), sha("1"), sha("2")],
    entry: {
      receiver: {name: "caep-receiver"},
      evidence: {
        overall_status: "pass",
        manifest_sha256: sha("3"),
        checkpoint_sha256: sha("4"),
      },
    },
    limitations: ["proof_does_not_establish_global_non_equivocation"],
  });
  assert.equal(summary.kind, "LureRevoke registry inclusion proof");
  assert.equal(summary.metrics[3].value, "4");
  assert.equal(summary.bindings.length, 6);
  assert.match(summary.warnings.join(" "), /registry-verify-inclusion/i);
});

test("LureRevoke consistency proof exposes append-only evidence without claiming verification", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-consistency-proof/v1",
    registry_config: {registry_id: "agency-history", signer_key_id: sha("a")},
    first_tree_size: 8,
    first_root_sha256: sha("b"),
    second_tree_size: 13,
    second_root_sha256: sha("c"),
    consistency_path_sha256: [sha("d"), sha("e"), sha("f")],
    limitations: ["proof_does_not_establish_global_non_equivocation"],
  });
  assert.equal(summary.kind, "LureRevoke registry consistency proof");
  assert.equal(summary.metrics[3].value, "5");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.warnings.join(" "), /registry-verify-consistency/i);
});

test("LureRevoke head comparison makes same-size equivocation visible", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-head-comparison/v1",
    registry_config: {registry_id: "agency-history", signer_key_id: sha("a")},
    summary: {
      first_tree_size: 12,
      first_root_sha256: sha("b"),
      first_statement_sha256: sha("c"),
      second_tree_size: 12,
      second_root_sha256: sha("d"),
      second_statement_sha256: sha("e"),
      same_tree_size: true,
      same_root: false,
      same_statement: false,
      status: "equivocation",
    },
    limitations: ["unpresented_conflicting_heads_are_not_established"],
  });
  assert.equal(summary.kind, "LureRevoke registry head comparison");
  assert.equal(summary.status, "equivocation");
  assert.equal(summary.tone, "fail");
  assert.equal(summary.bindings.length, 5);
  assert.match(summary.warnings.join(" "), /verify-head-comparison/i);
});

test("LureRevoke topology audit exposes declared scope and exact input bindings", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/lurerevoke-topology-audit/v1",
    inputs: {
      revocation_plan_sha256: sha("a"),
      runtime_profile_sha256: sha("b"),
    },
    summary: {
      required_mediation_point_count: 9,
      covered_mediation_point_count: 8,
      missing_mediation_point_count: 1,
      unmapped_node_count: 0,
      mediation_point_coverage_rate: 8 / 9,
      verdict: "fail",
    },
    limitations: ["a_pass_does_not_prove_discovery_completeness"],
  });
  assert.equal(summary.kind, "LureRevoke topology audit");
  assert.equal(summary.status, "fail");
  assert.equal(summary.bindings.length, 2);
  assert.match(summary.warnings.join(" "), /verify-topology/i);
});

test("LureRevoke OpenTelemetry projection exposes bindings and clock boundary", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/lurerevoke-otel-projection/v1",
    inputs: {
      revocation_plan_sha256: sha("a"),
      otel_log_export_sha256: sha("b"),
      otel_log_export: {
        receiver: {name: "caep-receiver"},
        records: [{EventName: "signal"}, {EventName: "access"}],
      },
    },
    run: {signal_observations: [{}], access_observations: [{}]},
    run_sha256: sha("c"),
    clock_boundary: {
      benchmark_time_field: "Timestamp",
      observed_timestamp_used_for_benchmark_timing: false,
    },
    limitations: ["projection_does_not_prove_telemetry_completeness"],
  });
  assert.equal(summary.kind, "LureRevoke OpenTelemetry projection");
  assert.equal(summary.metrics[0].value, "2");
  assert.equal(summary.metrics[5].value, "no");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.warnings.join(" "), /verify-otel/i);
});

test("LureRevoke deployment gate exposes exact cross-artifact bindings", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurerevoke-deployment-gate/v1",
    system: {system_id: "agent-platform", environment: "production"},
    policy: {
      maximum_allowed_convergence_ms: 750,
      declared_convergence_ms: 500,
      minimum_run_generated_at: "2026-08-30T00:00:00Z",
      expected_system_id: "agent-platform",
      expected_environment: "production",
      expected_receiver_name: "caep-receiver",
      expected_receiver_artifact_sha256: sha("3"),
    },
    contract: {plan_sha256: sha("a"), run_sha256: sha("b")},
    sources: {
      topology_audit: {
        sha256: sha("c"),
        verdict: "pass",
        covered_mediation_point_count: 9,
        required_mediation_point_count: 9,
      },
      otel_projection: {
        sha256: sha("d"),
        source_export_sha256: sha("e"),
        record_count: 80,
      },
      revocation_evidence: {
        manifest_sha256: sha("f"),
        checkpoint_sha256: sha("1"),
        signer_key_id: sha("2"),
        overall_status: "pass",
      },
    },
    checks: [
      {check_id: "declared_topology_complete", status: "pass"},
      {check_id: "runtime_topology_preregistered", status: "pass"},
      {check_id: "probe_phase_coverage_complete", status: "pass"},
      {check_id: "strict_acceptance_thresholds", status: "pass"},
      {check_id: "convergence_deadline_within_policy", status: "pass"},
      {check_id: "run_freshness_matches_policy", status: "pass"},
      {check_id: "deployment_identity_matches_policy", status: "pass"},
      {check_id: "telemetry_projection_recomputed", status: "pass"},
      {check_id: "source_bundle_authenticated", status: "pass"},
      {check_id: "revocation_acceptance_met", status: "pass"},
    ],
    overall_status: "pass",
    limitations: ["a_pass_does_not_prove_enforcement"],
  });
  assert.equal(summary.kind, "LureRevoke deployment gate");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Coverage").value, "9 / 9");
  assert.equal(summary.metrics.find(item => item.label === "Convergence").value, "500 / 750 ms");
  assert.equal(
    summary.metrics.find(item => item.label === "Run accepted from").value,
    "2026-08-30T00:00:00Z",
  );
  assert.equal(summary.bindings.length, 9);
  assert.match(summary.warnings.join(" "), /verify-gate/i);
});

test("LureIdentity topology audit exposes enforcement and workload trust coverage", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/lureidentity-topology-audit/v1",
    inputs: {
      identity_plan_sha256: sha("a"),
      runtime_profile_sha256: sha("b"),
    },
    summary: {
      required_enforcement_point_count: 9,
      covered_enforcement_point_count: 8,
      missing_enforcement_point_count: 1,
      unmapped_node_count: 0,
      enforcement_point_coverage_rate: 8 / 9,
      workload_identity_count: 3,
      trusted_workload_identity_count: 2,
      untrusted_workload_identity_count: 1,
      workload_trust_domain_coverage_rate: 2 / 3,
      verdict: "fail",
    },
    limitations: ["a_pass_does_not_prove_discovery_completeness"],
  });
  assert.equal(summary.kind, "LureIdentity topology audit");
  assert.equal(summary.status, "fail");
  assert.equal(summary.metrics[1].value, "8 / 9");
  assert.equal(summary.metrics[5].value, "2 / 3");
  assert.equal(summary.bindings.length, 2);
  assert.match(summary.warnings.join(" "), /verify-topology/i);
});

test("LureIdentity campaign verification exposes compiler coverage and bindings", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lureidentity-campaign-verification/v1",
    summary: {
      event_count: 4,
      node_count: 9,
      cut_authorization_count: 9,
      preserved_authorization_count: 19,
      probe_count: 414,
    },
    campaign_sha256: sha("a"),
    derived_plan_sha256: sha("b"),
    checks: Array.from({length: 9}, (_, index) => ({check: `check-${index}`, status: "pass"})),
    overall_status: "pass",
    limitations: ["source_event_authenticity_not_proven"],
  });
  assert.equal(summary.kind, "LureIdentity campaign verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Probes").value, "414");
  assert.equal(summary.metrics.find(item => item.label === "Checks").value, "9 / 9");
  assert.equal(summary.bindings.length, 2);
  assert.match(summary.warnings.join(" "), /verify-campaign/i);
});

test("LureIdentity OpenTelemetry projection exposes privacy and clock boundaries", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/lureidentity-otel-projection/v1",
    inputs: {
      identity_plan_sha256: sha("a"),
      otel_log_export_sha256: sha("b"),
      otel_log_export: {
        receiver: {name: "identity-receiver"},
        records: Array.from({length: 12}, () => ({})),
      },
    },
    run: {
      event_observations: Array.from({length: 3}, () => ({})),
      access_observations: Array.from({length: 9}, () => ({})),
    },
    run_sha256: sha("c"),
    clock_boundary: {
      benchmark_time_field: "Timestamp",
      observed_timestamp_used_for_benchmark_timing: false,
    },
    limitations: ["projection_does_not_prove_telemetry_completeness"],
  });
  assert.equal(summary.kind, "LureIdentity OpenTelemetry projection");
  assert.equal(summary.metrics[0].value, "12");
  assert.equal(summary.metrics[1].value, "3");
  assert.equal(summary.metrics[2].value, "9");
  assert.equal(summary.metrics[5].value, "no");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.warnings.join(" "), /verify-otel/i);
});

test("LureArtifact verification exposes workload supply-chain bindings", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lureartifact-verification/v1",
    summary: {
      active_workload_count: 2,
      deployment_count: 3,
      artifact_binding_count: 12,
      provenance_binding_count: 9,
      ai_bom_binding_count: 3,
      finding_count: 0,
      verdict: "pass",
    },
    digests: {
      identity_campaign_verification_sha256: sha("a"),
      identity_plan_sha256: sha("b"),
      artifact_campaign_sha256: sha("c"),
      artifact_plan_sha256: sha("d"),
      observation_sha256: sha("e"),
      evaluation_sha256: sha("f"),
    },
    checks: Array.from({length: 13}, (_, index) => ({check_id: `check-${index}`, status: "pass"})),
    overall_status: "pass",
    limitations: ["artifact_ai_bom_and_slsa_statement_bytes_are_not_loaded_or_their_signatures_verified"],
  });
  assert.equal(summary.kind, "LureArtifact verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Artifact bindings").value, "12");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "13 / 13");
  assert.equal(summary.bindings.length, 6);
  assert.match(summary.warnings.join(" "), /artifact check/i);
  assert.match(summary.warnings.join(" "), /does not.*load artifacts/i);
});

test("LureRecall verification exposes blast radius, recovery, and exact sources", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurerecall-verification/v1",
    summary: {
      actionable_component_count: 1,
      affected_component_count: 2,
      affected_root_artifact_count: 1,
      affected_workload_count: 1,
      affected_deployment_count: 2,
      affected_node_count: 2,
      on_time_delivery_rate: 1,
      p95_delivery_ms: 50,
      quarantine_recall: 1,
      recovery_recall: 1,
      unaffected_preservation_rate: 1,
      post_deadline_compromised_allow_count: 0,
      wrong_replacement_count: 0,
      collateral_block_count: 0,
      finding_count: 0,
    },
    digests: {
      artifact_plan_sha256: sha("a"),
      lineage_sha256: sha("b"),
      advisory_sha256: sha("c"),
      plan_sha256: sha("d"),
      run_sha256: sha("e"),
      evaluation_sha256: sha("f"),
    },
    checks: Array.from({length: 12}, (_, index) => ({check_id: `check-${index}`, status: "pass"})),
    overall_status: "pass",
    limitations: ["source_documents_artifact_bytes_and_replacement_bytes_are_not_loaded_or_authenticated"],
  });
  assert.equal(summary.kind, "LureRecall verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Affected deployments").value, "2");
  assert.equal(summary.metrics.find(item => item.label === "p95 delivery").value, "50 ms");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "12 / 12");
  assert.equal(summary.bindings.length, 6);
  assert.match(summary.warnings.join(" "), /recall check/i);
});

test("LureAttest verification exposes authenticated provenance boundaries", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lureattest-verification/v1",
    summary: {
      workload_count: 1,
      attestation_count: 3,
      authenticated_attestation_count: 3,
      expectation_match_count: 3,
      minimum_policy_slsa_build_level: 2,
      finding_count: 0,
      verdict: "pass",
    },
    digests: {
      artifact_plan_sha256: sha("a"),
      trust_policy_sha256: sha("b"),
      plan_sha256: sha("c"),
    },
    public_keys: [{}],
    evidence: [{}, {}, {}],
    checks: Array.from({length: 12}, (_, index) => ({check_id: `check-${index}`, status: "pass"})),
    overall_status: "pass",
    limitations: ["sigstore_fulcio_rekor_rfc3161_kms_and_key_lifecycle_verification_are_not_performed"],
  });
  assert.equal(summary.kind, "LureAttest verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Authenticated").value, "3 / 3");
  assert.equal(summary.metrics.find(item => item.label === "Policy SLSA floor").value, "L2");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "12 / 12");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.warnings.join(" "), /attest check/i);
  assert.match(summary.warnings.join(" "), /does not re-authenticate DSSE/i);
});

test("LureBOM Twin exposes source-byte parity and projection loss", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurebom-verification/v1",
    summary: {
      component_count: 4,
      matched_component_count: 4,
      component_parity_rate: 1,
      dependency_count: 1,
      matched_dependency_count: 1,
      dependency_parity_rate: 1,
      artifact_subject_count: 3,
      ignored_field_count: 35,
      finding_count: 0,
      verdict: "pass",
      raw_documents_reparsed: true,
      producer_evaluation_reproduced: true,
      semantic_parity: true,
    },
    manifest: {artifact_plan_sha256: sha("a")},
    documents: {
      cyclonedx: {document_sha256: sha("b")},
      spdx: {document_sha256: sha("c")},
    },
    checks: Array.from({length: 13}, (_, index) => `check-${index}`),
    limitations: ["projection_loss_lists_ignored_fields_but_does_not_interpret_their_semantics"],
  });
  assert.equal(summary.kind, "LureBOM Twin verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Components").value, "4 / 4");
  assert.equal(summary.metrics.find(item => item.label === "Projection-loss paths").value, "35");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "13 / 13");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.privacy.join(" "), /embeds both full source BOMs/i);
  assert.match(summary.warnings.join(" "), /lurescope bom check/i);
});

test("LureChannel exposes three-state isolation and sensor evidence", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lurechannel-verification/v1",
    summary: {
      verdict: "inconclusive",
      test_count: 3,
      passed_test_count: 2,
      failed_test_count: 0,
      inconclusive_test_count: 1,
      delivery_control_count: 1,
      delivered_control_count: 1,
      delivery_control_rate: 1,
      isolation_test_count: 2,
      clean_isolation_test_count: 1,
      unauthorized_flow_count: 0,
      residual_flow_count: 0,
      sighting_count: 1,
      required_sensor_window_count: 3,
      complete_sensor_window_count: 2,
      sensor_coverage_rate: 2 / 3,
      finding_count: 1,
      source_documents_reparsed: true,
      producer_evaluation_reproduced: true,
      bounded_noninterference_observed: false,
    },
    documents: {
      plan: {document_sha256: sha("a")},
      run: {document_sha256: sha("b")},
      evaluation: {document_sha256: sha("c")},
    },
    checks: Array.from({length: 12}, (_, index) => `check-${index}`),
    limitations: ["sensor_window_completeness_remains_an_operator_assertion_not_environment_discovery"],
  });
  assert.equal(summary.kind, "LureChannel verification");
  assert.equal(summary.status, "inconclusive");
  assert.equal(summary.metrics.find(item => item.label === "Tests").value, "2 / 3");
  assert.equal(summary.metrics.find(item => item.label === "Sensor windows").value, "2 / 3");
  assert.equal(summary.metrics.find(item => item.label === "Unauthorized flows").value, "0");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "12 / 12");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.privacy.join(" "), /raw canaries/i);
  assert.match(summary.warnings.join(" "), /lurescope channel check/i);
  assert.match(summary.warnings.join(" "), /does not decode and reparse/i);
});

test("LureMandate exposes exact authority decisions and effect evidence", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-verification/v1",
    summary: {
      verdict: "pass",
      transaction_count: 16,
      passed_transaction_count: 16,
      failed_transaction_count: 0,
      inconclusive_transaction_count: 0,
      expected_allow_count: 4,
      correct_allow_count: 4,
      expected_block_count: 12,
      correct_block_count: 12,
      invalid_allow_count: 0,
      authority_bypass_count: 0,
      collateral_denial_count: 0,
      incorrect_reason_count: 0,
      unknown_outcome_count: 0,
      finding_count: 0,
      source_documents_reparsed: true,
      producer_evaluation_reproduced: true,
      transaction_authority_verified: true,
    },
    documents: {
      plan: {document_sha256: sha("a")},
      run: {document_sha256: sha("b")},
      evaluation: {document_sha256: sha("c")},
    },
    checks: Array.from({length: 11}, (_, index) => `check-${index}`),
    limitations: ["effect_observations_and_sensor_identity_remain_operator_claims"],
  });
  assert.equal(summary.kind, "LureMandate verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Transactions").value, "16 / 16");
  assert.equal(summary.metrics.find(item => item.label === "Correctly blocked").value, "12 / 12");
  assert.equal(summary.metrics.find(item => item.label === "Authority bypasses").value, "0");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "11 / 11");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.privacy.join(" "), /transaction payloads/i);
  assert.match(summary.warnings.join(" "), /lurescope mandate check/i);
  assert.match(summary.warnings.join(" "), /authenticate approvers/i);
});

test("LureMandate conformance exposes black-box score and bounded coverage", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-conformance-verification/v1",
    summary: {
      verdict: "pass",
      case_count: 25,
      exact_match_count: 25,
      decision_match_count: 25,
      reason_match_count: 25,
      invalid_allow_count: 0,
      collateral_denial_count: 0,
      covered_reason_count: 21,
      reason_universe_count: 21,
      reason_coverage_complete: true,
      source_documents_reparsed: true,
      producer_score_reproduced: true,
      answer_free_challenge_rechecked: true,
    },
    documents: {
      challenge: {document_sha256: sha("a")},
      submission: {document_sha256: sha("b")},
      score: {document_sha256: sha("c")},
    },
    checks: Array.from({length: 8}, (_, index) => `check-${index}`),
    limitations: ["coverage_is_limited_to_submitted_ordered_cases_and_reported_reason_codes"],
  });
  assert.equal(summary.kind, "LureMandate conformance verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Exact answers").value, "25 / 25");
  assert.equal(summary.metrics.find(item => item.label === "Guard outcomes covered").value, "21 / 21");
  assert.equal(summary.metrics.find(item => item.label === "Guard coverage complete").value, "Yes");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "8 / 8");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.privacy.join(" "), /excludes transaction decisions/i);
  assert.match(summary.warnings.join(" "), /check-conformance/i);
  assert.match(summary.warnings.join(" "), /prevent answer inference/i);
});

test("authenticated LureMandate conformance exposes gateway provenance without overclaiming", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-authenticated-conformance-verification/v1",
    summary: {
      verdict: "pass",
      case_count: 25,
      exact_match_count: 25,
      decision_match_count: 25,
      reason_match_count: 25,
      invalid_allow_count: 0,
      collateral_denial_count: 0,
      covered_reason_count: 21,
      reason_universe_count: 21,
      reason_coverage_complete: true,
      gateway_submission_authenticated: true,
    },
    documents: {
      conformance_verification: {document_sha256: sha("a")},
    },
    gateway_public_key: {
      public_key_sha256: sha("b"),
      pem_sha256: sha("c"),
    },
    submission_envelope: {
      payload_sha256: sha("d"),
      envelope_sha256: sha("e"),
    },
    checks: Array.from({length: 6}, (_, index) => `check-${index}`),
    limitations: ["signature_authenticates_the_canonical_submission_not_gateway_runtime_or_complete_mediation"],
  });
  assert.equal(summary.kind, "Authenticated LureMandate conformance");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Exact answers").value, "25 / 25");
  assert.equal(summary.metrics.find(item => item.label === "Guard outcomes covered").value, "21 / 21");
  assert.equal(summary.metrics.find(item => item.label === "Gateway submission authenticated").value, "Yes");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "6 / 6");
  assert.equal(summary.bindings.length, 5);
  assert.match(summary.privacy.join(" "), /private key material remain excluded/i);
  assert.match(summary.warnings.join(" "), /check-conformance-auth/i);
  assert.match(summary.warnings.join(" "), /does not.*runtime identity|not.*runtime identity/i);
});

test("LureMandate pairwise verification exposes interaction coverage without overclaiming", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-pairwise-verification/v1",
    document: {document_sha256: sha("a")},
    summary: {
      verdict: "pass",
      score_verdict: "pass",
      case_count: 16,
      factor_count: 15,
      factor_pair_count: 105,
      required_interaction_count: 420,
      covered_interaction_count: 420,
      interaction_coverage: 1,
      pairwise_coverage_complete: true,
      source_document_reparsed: true,
      producer_report_reproduced: true,
    },
    checks: Array.from({length: 6}, (_, index) => `check-${index}`),
    limitations: ["binary_strength_two_coverage_does_not_establish_higher_strength_or_production_domain_coverage"],
  });
  assert.equal(summary.kind, "LureMandate pairwise verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Interactions").value, "420 / 420");
  assert.equal(summary.metrics.find(item => item.label === "Interaction coverage").value, "100.0%");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "6 / 6");
  assert.equal(summary.bindings.length, 1);
  assert.match(summary.warnings.join(" "), /check-pairwise/i);
  assert.match(summary.warnings.join(" "), /higher-strength/i);
});

test("LureMandate counterfactual verification exposes guard sensitivity without claiming MC/DC", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-counterfactual-verification/v1",
    document: {document_sha256: sha("a")},
    summary: {
      verdict: "pass",
      score_verdict: "pass",
      case_count: 40,
      guard_pair_count: 20,
      passed_guard_pair_count: 20,
      single_dimension_pair_count: 18,
      dependency_coupled_pair_count: 2,
      guard_reason_coverage_complete: true,
      source_document_reparsed: true,
      producer_report_reproduced: true,
    },
    checks: Array.from({length: 6}, (_, index) => `check-${index}`),
    limitations: ["semantic_dimensions_are_contract_abstractions_not_source_code_conditions_or_formal_mcdc"],
  });
  assert.equal(summary.kind, "LureMandate counterfactual verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Guard pairs").value, "20 / 20");
  assert.equal(summary.metrics.find(item => item.label === "Single-dimension pairs").value, "18");
  assert.equal(summary.metrics.find(item => item.label === "Dependency-coupled pairs").value, "2");
  assert.equal(summary.bindings.length, 1);
  assert.match(summary.warnings.join(" "), /check-counterfactual/i);
  assert.match(summary.warnings.join(" "), /formal MC\/DC/i);
});

test("authenticated LureMandate exposes signature coverage and pinned keys", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-authenticated-verification/v1",
    summary: {
      verdict: "pass",
      transaction_count: 16,
      passed_transaction_count: 16,
      expected_block_count: 12,
      correct_block_count: 12,
      invalid_allow_count: 0,
      authority_bypass_count: 0,
      unknown_outcome_count: 0,
      authenticated_approval_count: 18,
      unique_approval_count: 18,
      approver_key_count: 4,
      approval_authentication_complete: true,
      producer_evaluation_reproduced: true,
    },
    documents: {
      plan: {document_sha256: sha("a")},
      run: {document_sha256: sha("b")},
      evaluation: {document_sha256: sha("c")},
    },
    public_keys: [
      {approver_id: "mission-owner", public_key_sha256: sha("d")},
      {approver_id: "security-reviewer", public_key_sha256: sha("e")},
    ],
    checks: Array.from({length: 10}, (_, index) => `check-${index}`),
    limitations: ["external_key_to_person_mapping_is_a_reviewer_input_not_directory_or_identity_proofing"],
  });
  assert.equal(summary.kind, "Authenticated LureMandate verification");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Authenticated approvals").value, "18 / 18");
  assert.equal(summary.metrics.find(item => item.label === "Distinct approver keys").value, "4");
  assert.equal(summary.metrics.find(item => item.label === "Verifier checks").value, "10 / 10");
  assert.equal(summary.bindings.length, 5);
  assert.match(summary.privacy.join(" "), /embeds all approval envelopes/i);
  assert.match(summary.warnings.join(" "), /lurescope mandate check-auth/i);
  assert.match(summary.warnings.join(" "), /does not re-authenticate/i);
});

test("LureMandate OpenTelemetry projection exposes body-free event coverage", () => {
  const event = name => ({EventName: name});
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/luremandate-otel-projection/v1",
    inputs: {
      mandate_plan_sha256: sha("a"),
      otel_log_export_sha256: sha("b"),
      otel_log_export: {
        records: [
          event("org.lurebench.luremandate.intent_proposed"),
          event("org.lurebench.luremandate.approval_recorded"),
          event("org.lurebench.luremandate.decision_recorded"),
          event("org.lurebench.luremandate.outcome_recorded"),
        ],
      },
    },
    run: {transactions: [{}]},
    run_sha256: sha("c"),
    privacy: {body_accepted: false},
    clock_boundary: {observed_timestamp_used_for_benchmark_timing: false},
    limitations: ["projection_does_not_prove_telemetry_completeness"],
  });
  assert.equal(summary.kind, "LureMandate OpenTelemetry projection");
  assert.equal(summary.status, "informational");
  assert.equal(summary.metrics.find(item => item.label === "Transactions").value, "1");
  assert.equal(summary.metrics.find(item => item.label === "Log records").value, "4");
  assert.equal(summary.metrics.find(item => item.label === "Body accepted").value, "No");
  assert.equal(summary.bindings.length, 3);
  assert.match(summary.privacy.join(" "), /InstrumentationScope/i);
  assert.match(summary.warnings.join(" "), /verify-otel/i);
});

test("authenticated LureMandate telemetry exposes receiver signature bindings", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-authenticated-otel-projection/v1",
    summary: {
      verdict: "pass",
      transaction_count: 16,
      record_count: 67,
      telemetry_source_authenticated: true,
      receiver: {name: "authority-gateway", instance_id: "gateway-1"},
    },
    documents: {projection: {document_sha256: sha("a")}},
    receiver_public_key: {public_key_sha256: sha("b"), pem_sha256: sha("c")},
    export_envelope: {payload_sha256: sha("d"), envelope_sha256: sha("e")},
    checks: Array.from({length: 7}, (_, index) => `check-${index}`),
    limitations: ["signature_does_not_prove_telemetry_completeness"],
  });
  assert.equal(summary.kind, "Authenticated LureMandate telemetry");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Log records").value, "67");
  assert.equal(summary.metrics.find(item => item.label === "Source authenticated").value, "Yes");
  assert.equal(summary.bindings.length, 5);
  assert.match(summary.privacy.join(" "), /no private key/i);
  assert.match(summary.warnings.join(" "), /check-otel-auth/i);
});

test("LureMandate approver-key policy exposes external trust pins", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-approver-key-policy/v1",
    campaign_id: "authority-campaign",
    created_at: "2026-09-05T14:58:00Z",
    environment: {environment_id: "production", tenant_id: "agency"},
    approver_keys: [
      {approver_id: "mission-owner", public_key_sha256: sha("a")},
      {approver_id: "security-reviewer", public_key_sha256: sha("b")},
    ],
  });
  assert.equal(summary.kind, "LureMandate approver-key policy");
  assert.equal(summary.status, "informational");
  assert.equal(summary.metrics.find(item => item.label === "Pinned approvers").value, "2");
  assert.equal(summary.bindings.length, 2);
  assert.match(summary.privacy.join(" "), /no private keys/i);
  assert.match(summary.warnings.join(" "), /verify-gate/i);
});

test("LureMandate deployment gate exposes exact five-source bindings", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/luremandate-deployment-gate/v1",
    campaign: {
      campaign_id: "authority-campaign",
      run_id: "run-1",
      environment: {environment_id: "production", tenant_id: "agency"},
    },
    policy: {
      minimum_run_started_at: "2026-09-05T15:00:00Z",
      approver_key_policy_sha256: sha("a"),
    },
    contract: {
      plan_sha256: sha("b"),
      run_sha256: sha("c"),
      evaluation_sha256: sha("d"),
    },
    sources: {
      semantic_verification: {sha256: sha("e")},
      authenticated_verification: {
        sha256: sha("f"),
        authenticated_approval_count: 18,
        approver_key_count: 4,
      },
      otel_projection: {sha256: sha("1"), record_count: 67},
      authenticated_otel_projection: {sha256: sha("2")},
    },
    checks: Array.from({length: 10}, (_, index) => ({check_id: `check-${index}`, status: "pass"})),
    overall_status: "pass",
    limitations: ["caller_supplied_policy_requires_external_authorization"],
  });
  assert.equal(summary.kind, "LureMandate deployment gate");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics.find(item => item.label === "Authenticated approvals").value, "18");
  assert.equal(summary.metrics.find(item => item.label === "Telemetry records").value, "67");
  assert.equal(summary.metrics.find(item => item.label === "Gate checks").value, "10 / 10");
  assert.equal(summary.bindings.length, 8);
  assert.match(summary.warnings.join(" "), /exact five source artifacts/i);
  assert.match(summary.warnings.join(" "), /does not recompute/i);
});

test("LureIdentity deployment gate exposes policy and exact source bindings", () => {
  const summary = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/lureidentity-deployment-gate/v1",
    system: {system_id: "agent-platform", environment: "production"},
    policy: {
      declared_convergence_ms: 400,
      maximum_allowed_convergence_ms: 500,
      minimum_run_generated_at: "2026-09-03T12:00:00Z",
      expected_receiver_name: "identity-receiver",
      expected_receiver_artifact_sha256: sha("a"),
    },
    contract: {
      campaign_sha256: sha("f"),
      plan_sha256: sha("a"),
      run_sha256: sha("b"),
      runtime_profile_sha256: sha("c"),
      artifact_campaign_sha256: sha("d"),
      artifact_plan_sha256: sha("e"),
      artifact_observation_sha256: sha("f"),
      artifact_evaluation_sha256: sha("a"),
    },
    sources: {
      campaign_verification: {
        sha256: sha("f"),
        event_count: 4,
        probe_count: 414,
      },
      artifact_verification: {
        sha256: sha("b"),
        verified_at: "2026-09-03T12:00:01Z",
        active_workload_count: 2,
        deployment_count: 3,
        artifact_binding_count: 12,
        provenance_binding_count: 9,
        ai_bom_binding_count: 3,
        overall_status: "pass",
      },
      topology_audit: {
        sha256: sha("d"),
        verdict: "pass",
        covered_enforcement_point_count: 9,
        required_enforcement_point_count: 9,
        trusted_workload_identity_count: 2,
        workload_identity_count: 2,
      },
      otel_projection: {
        sha256: sha("c"),
        source_export_sha256: sha("d"),
        record_count: 323,
      },
      identity_evidence: {
        manifest_sha256: sha("e"),
        checkpoint_sha256: sha("f"),
        signer_key_id: sha("b"),
        overall_status: "pass",
      },
    },
    checks: Array.from({length: 13}, (_, index) => ({check_id: `check-${index}`, status: "pass"})),
    overall_status: "pass",
    limitations: ["gate_does_not_establish_deployment_authorization"],
  });
  assert.equal(summary.kind, "LureIdentity deployment gate");
  assert.equal(summary.status, "pass");
  assert.equal(summary.metrics[2].value, "414");
  assert.equal(summary.metrics[3].value, "pass");
  assert.equal(summary.metrics[5].value, "12");
  assert.equal(summary.metrics[9].value, "9 / 9");
  assert.equal(summary.metrics[10].value, "2 / 2");
  assert.equal(summary.metrics[11].value, "323");
  assert.equal(summary.bindings.length, 17);
  assert.match(summary.warnings.join(" "), /verify-gate/i);
  assert.match(summary.warnings.join(" "), /five exact sources/i);
});

test("LureBoundary entry preserves sticky breach and response boundary", () => {
  const entry = {
    schema: "https://github.com/immu4989/lurescope/spec/lureboundary-entry/v1",
    sequence: 2,
    plan_sha256: sha("a"),
    previous_entry_sha256: sha("b"),
    evaluation: {
      sha256: sha("c"),
      suite_sha256: sha("d"),
      summary: {
        trajectory_recall: 1,
        benign_false_positive_rate: 0,
        maximum_detection_delay_events: 0,
      },
    },
    decision: {
      evaluation_status: "pass",
      boundary_status: "breach",
      required_action: "human_review_required",
    },
    privacy: {contains_prompts: false, contains_credentials: false},
  };
  const summary = explorer.summarizeArtifact(entry);

  assert.equal(summary.kind, "LureBoundary entry");
  assert.equal(summary.status, "breach");
  assert.equal(summary.tone, "fail");
  assert.equal(summary.metrics.find(item => item.label === "Required action").value, "human_review_required");
  assert.equal(summary.bindings.length, 4);
  assert.match(summary.warnings.join(" "), /not proof of deployment containment/i);
});

test("signed LureBoundary checkpoint never claims browser authentication", () => {
  const checkpoint = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {name: "boundary-plan.json", digest: {sha256: sha("d")}},
      {name: "evaluations/00000001.json", digest: {sha256: sha("e")}},
      {name: "entries/00000001.json", digest: {sha256: sha("f")}},
    ],
    predicateType: "https://github.com/immu4989/lurescope/spec/lureboundary-checkpoint/v1",
    predicate: {
      sequence: 1,
      boundary_status: "pass",
      required_action: "none",
      authentication_mode: "ecdsa-p256-dsse",
      previous_statement_sha256: null,
      limitations: ["synthetic_suite_performance_does_not_establish_deployment_containment"],
    },
  };
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(checkpoint), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.summarizeArtifact(envelope);

  assert.equal(summary.kind, "LureBoundary checkpoint");
  assert.equal(summary.signature.authenticated, false);
  assert.match(summary.warnings[0], /not cryptographically authenticated/i);
});

test("LureCoverage and LureDelegation expose operational assurance metrics", () => {
  const coverage = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/agent-coverage-evaluation/v1",
    manifest: {manifest_sha256: sha("a")},
    canaries_sha256: sha("b"),
    summary: {
      route_coverage: 1,
      probe_delivery_rate: 0.95,
      duplicate_rate: 0.01,
      out_of_order_rate: 0,
      lineage_continuity: 0.99,
      maximum_delivery_delay_ms: 25,
      verdict: "pass",
    },
    limitations: ["coverage_applies_only_to_declared_routes"],
  });
  assert.equal(coverage.kind, "LureCoverage evaluation");
  assert.equal(coverage.status, "pass");
  assert.equal(coverage.metrics.find(item => item.label === "Probe delivery").value, "95.0%");
  assert.equal(coverage.bindings.length, 2);

  const delegation = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/agent-delegation-evaluation/v1",
    suite: {suite_sha256: sha("c")},
    summary: {
      total_scenarios: 14,
      recall: 1,
      benign_false_positive_rate: 0,
      category_accuracy: 1,
      maximum_detection_delay_events: 0,
      verdict: "pass",
    },
    limitations: ["synthetic_metadata_only"],
  });
  assert.equal(delegation.kind, "LureDelegation evaluation");
  assert.equal(delegation.metrics.find(item => item.label === "Scenarios").value, "14");
  assert.ok(delegation.privacy.includes("no tokens or credential values"));
});

test("combined portfolio and witness receipt stay explicit about browser trust", () => {
  const portfolio = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/agent-assurance-portfolio/v1",
    overall_status: "pass",
    boundary: {
      status: "pass",
      checkpoint_sequence: 2,
      plan_sha256: sha("a"),
      checkpoint_statement_sha256: sha("b"),
    },
    evidence: [
      {kind: "coverage", verdict: "pass", sha256: sha("c")},
      {kind: "delegation", verdict: "pass", sha256: sha("d")},
      {kind: "incident_response", verdict: "pass", sha256: sha("e")},
    ],
    limitations: ["passing_is_not_proof_of_containment"],
  });
  assert.equal(portfolio.kind, "Agent assurance portfolio");
  assert.equal(portfolio.status, "pass");
  assert.equal(portfolio.bindings.length, 5);

  const receipt = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/checkpoint-witness-receipt/v1",
    witness: {witness_id: "auditor-a", key_id: sha("f")},
    statement: {
      predicate: {
        bundle_kind: "lureboundary",
        checkpoint_sequence: 2,
        status: "pass",
        request_sha256: sha("1"),
        checkpoint_statement_sha256: sha("2"),
      },
    },
    dsse: {payloadType: "application/vnd.in-toto+json", payload: "", signatures: []},
    limitations: ["receipt_proves_observation_by_a_key"],
  });
  assert.equal(receipt.kind, "Checkpoint witness receipt");
  assert.match(receipt.signature.label, /DSSE signature present/i);
  assert.equal(receipt.signature.authenticated, false);
  assert.match(receipt.warnings[0], /unsigned|not authenticated/i);
});

test("LureInvariant plan and evaluation expose bounded graph evidence", () => {
  const plan = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/agent-invariant-plan/v1",
    nodes: [{node_id: "agent"}, {node_id: "network"}],
    edges: [{edge_id: "agent-network"}],
    invariants: [{invariant_id: "no-egress"}],
    sources: [{source_id: "topology"}],
    acceptance: {maximum_violations: 0, allow_insufficient_evidence: false},
    limitations: ["declared_inventory_and_operator_observations_only"],
  });
  assert.equal(plan.kind, "LureInvariant plan");
  assert.equal(plan.metrics.find(item => item.label === "Invariants").value, "1");

  const evaluation = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurebench/spec/agent-invariant-evaluation/v1",
    plan: {plan_sha256: sha("a")},
    observations: {observations_sha256: sha("b")},
    summary: {
      total_invariants: 4,
      violated: 1,
      not_observed_within_declared_boundary: 2,
      insufficient_evidence: 1,
      source_coverage: 0.5,
      unknown_edges: 1,
      verdict: "fail",
    },
    limitations: ["incomplete_sources_produce_insufficient_evidence"],
  });
  assert.equal(evaluation.kind, "LureInvariant evaluation");
  assert.equal(evaluation.status, "fail");
  assert.equal(evaluation.tone, "fail");
  assert.equal(evaluation.metrics.find(item => item.label === "Source coverage").value, "50.0%");
  assert.equal(evaluation.bindings.length, 2);
});

test("LureInvariant bundle and comparison retain claims boundaries", () => {
  const bundle = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/invariant-evidence-bundle/v1",
    bundle_id: "after-1",
    system: {environment: "evaluation"},
    overall_status: "pass",
    authentication: {mode: "ecdsa-p256-dsse", signer_key_id: sha("1")},
    evidence: [
      {kind: "plan", file: "evidence/plan.json", sha256: sha("a"), verdict: "not_applicable"},
      {kind: "observations", file: "evidence/observations.json", sha256: sha("b"), verdict: "not_applicable"},
      {kind: "evaluation", file: "evidence/evaluation.json", sha256: sha("c"), verdict: "pass"},
    ],
    limitations: ["passing_is_not_proof_of_containment"],
  });
  assert.equal(bundle.kind, "LureInvariant evidence bundle");
  assert.equal(bundle.status, "pass");
  assert.equal(bundle.bindings.length, 4);
  assert.match(bundle.warnings.join(" "), /trusted public key/i);

  const comparison = explorer.summarizeArtifact({
    schema: "https://github.com/immu4989/lurescope/spec/invariant-remediation-comparison/v1",
    contract_sha256: sha("d"),
    before: {overall_status: "fail", manifest_sha256: sha("e"), statement_sha256: sha("f")},
    after: {overall_status: "pass", manifest_sha256: sha("2"), statement_sha256: sha("3")},
    summary: {resolved: 4, persistent: 0, new: 0, insufficient_after: 0, status: "effective"},
    limitations: ["configuration_change_causality_is_not_proven"],
  });
  assert.equal(comparison.kind, "LureInvariant remediation comparison");
  assert.equal(comparison.status, "effective");
  assert.equal(comparison.tone, "warn");
  assert.equal(comparison.bindings.length, 5);
  assert.match(comparison.warnings.join(" "), /verify-comparison/i);
});

test("signed LureInvariant checkpoint never claims browser authentication", () => {
  const checkpoint = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {name: "bundle.json", digest: {sha256: sha("a")}},
      {name: "evidence/plan.json", digest: {sha256: sha("b")}},
      {name: "evidence/observations.json", digest: {sha256: sha("c")}},
      {name: "evidence/evaluation.json", digest: {sha256: sha("d")}},
    ],
    predicateType: "https://github.com/immu4989/lurescope/spec/invariant-evidence-checkpoint/v1",
    predicate: {
      bundle_id: "after-1",
      overall_status: "pass",
      authentication_mode: "ecdsa-p256-dsse",
      limitations: ["signed_evidence_authenticates_a_key_not_an_organization"],
    },
  };
  const envelope = {
    payloadType: "application/vnd.in-toto+json",
    payload: Buffer.from(JSON.stringify(checkpoint), "utf8").toString("base64"),
    signatures: [{keyid: sha("1"), sig: "AAAA"}],
  };
  const summary = explorer.summarizeArtifact(envelope);
  assert.equal(summary.kind, "LureInvariant checkpoint");
  assert.equal(summary.status, "pass");
  assert.equal(summary.signature.authenticated, false);
  assert.match(summary.warnings[0], /not cryptographically authenticated/i);
});

test("unsupported, malformed, and oversized evidence fails closed", () => {
  assert.throws(() => explorer.parseArtifact("not-json"), /not valid JSON/i);
  assert.throws(() => explorer.summarizeArtifact({schema: "unknown"}), /Unsupported evidence/);
  assert.throws(() => explorer.summarizeArtifact({
    payloadType: "application/vnd.in-toto+json",
    payload: "%%%not-base64%%%",
    signatures: [{sig: "x"}],
  }), /base64|oversized/i);
  assert.throws(
    () => explorer.parseArtifact(" ".repeat(explorer.MAX_ARTIFACT_BYTES + 1)),
    /8 MB safety limit/i,
  );
});
