"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return {promise, resolve, reject};
}
const tick = () => new Promise(resolve => setImmediate(resolve));

function mount(evidence = {parseArtifact: raw => JSON.parse(raw)}) {
  const html = fs.readFileSync(path.join(__dirname, '../lurescope/static/index.html'), 'utf8');
  const nodes = new Map();
  for (const match of html.matchAll(/id="([^"]+)"/g)) nodes.set(match[1], {
    value: '', textContent: '', innerHTML: '', style: {}, disabled: false, listeners: {},
    addEventListener(name, callback) { this.listeners[name] = callback; },
  });
  nodes.get('text').value = 'synthetic current message';
  nodes.get('detector').value = 'heuristic-v0';
  const requests = [], downloads = [];
  const context = vm.createContext({URLSearchParams, Blob, TextDecoder, btoa,
    URL: {createObjectURL: () => 'blob:synthetic', revokeObjectURL() {}},
    window: {location: {search: '', hostname: 'localhost', protocol: 'http:'},
      LureScopeEvidence: evidence},
    document: {
      getElementById(id) { assert.ok(nodes.has(id), `unknown DOM ID: ${id}`); return nodes.get(id); },
      querySelectorAll() { return []; },
      body: {appendChild() {}},
      createElement() { return {click() { downloads.push(this.download); }, remove() {}}; },
    },
    fetch(route, options) {
      const pending = deferred();
      if (route !== 'capabilities') requests.push({route, options, ...pending,
        respond(data) { pending.resolve({ok: true, json: async () => data}); }});
      return pending.promise; // Initialization intentionally remains pending.
    },
  });
  const script = html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
  vm.runInContext(script, context);
  vm.runInContext('engineReady = true', context);
  return {nodes, requests, downloads, context, run: code => vm.runInContext(code, context)};
}

const score = probability => ({fraud_probability: probability, threshold: .5,
  label: probability >= .5 ? 'fraud' : 'benign', detector: 'heuristic-v0', signals: []});
const triage = subject => ({risk_tier: 'low', subject, from_address: 'synthetic@example.test',
  content_probability: .1, threshold: .5, evidence: [], recommended_action: 'Normal controls'});

test('real uncertainty intake renders grouped intervals and the correct replay guidance without requests', async () => {
  const ui = mount(require('../lurescope/static/evidence-explorer.js'));
  const payload = fs.readFileSync(path.join(__dirname, 'fixtures/cluster-uncertainty.json'));
  ui.context.file = {name: 'private-report.json', size: payload.length, arrayBuffer: async () => payload};
  await ui.run('exploreEvidence(file)');
  assert.equal(ui.nodes.get('evidenceErr').textContent, '');
  assert.equal(ui.nodes.get('evidenceResult').style.display, 'block');
  assert.match(ui.nodes.get('artifactMetrics').innerHTML, /Records \/ resampling units/);
  assert.match(ui.nodes.get('artifactMetrics').innerHTML, /conditional on defined draws/);
  assert.match(ui.nodes.get('artifactSignature').textContent, /lurebench verify-uncertainty/);
  assert.doesNotMatch(ui.nodes.get('artifactSignature').textContent, /LureScope CLI verifier/);
  assert.match(ui.nodes.get('artifactWarnings').innerHTML, /does not rerun bootstrap/);
  assert.equal(ui.requests.length, 0);
});

test('real trial intake renders a local-only table and clears it for another artifact', async () => {
  const ui = mount(require('../lurescope/static/evidence-explorer.js'));
  const report = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/trial-report.json')));
  report.detector.name = '<img src=x onerror=alert(1)>';
  const payload = Buffer.from(JSON.stringify(report));
  ui.context.file = {size: payload.length, arrayBuffer: async () => payload};
  await ui.run('exploreEvidence(file)');
  assert.equal(ui.nodes.get('evidenceErr').textContent, '');
  assert.equal(ui.nodes.get('artifactTrials').hidden, false);
  assert.equal((ui.nodes.get('artifactTrialRows').innerHTML.match(/<tr>/g) || []).length, 3);
  assert.match(ui.nodes.get('artifactTrialRows').innerHTML, /3 \/ 4 \(75.0%\)/);
  assert.match(ui.nodes.get('artifactMetrics').innerHTML, /&lt;img/);
  assert.doesNotMatch(ui.nodes.get('artifactMetrics').innerHTML, /<img/);
  assert.match(ui.nodes.get('artifactSignature').textContent, /lurebench verify-trials/);
  assert.match(ui.nodes.get('artifactState').className, /neutral/);
  const other = fs.readFileSync(path.join(__dirname, 'fixtures/prediction-import.json'));
  ui.context.other = {size: other.length, arrayBuffer: async () => other};
  await ui.run('exploreEvidence(other)');
  assert.equal(ui.nodes.get('artifactTrials').hidden, true);
  assert.equal(ui.nodes.get('artifactTrialRows').innerHTML, '');
  assert.equal(ui.requests.length, 0);
});

test('operational groups render escaped rows locally and clear after invalid or changed input', async () => {
  const ui = mount(require('../lurescope/static/evidence-explorer.js'));
  const report = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/trial-slice-report.json')));
  report.groups[0].value = '<img src=x onerror=alert(1)>';
  report.overall.detector.name = '<svg onload=alert(1)>';
  const payload = Buffer.from(JSON.stringify(report));
  ui.context.file = {size: payload.length, arrayBuffer: async () => payload};
  await ui.run('exploreEvidence(file)');
  assert.equal(ui.nodes.get('artifactGroups').hidden, false);
  const rows = ui.nodes.get('artifactGroupRows').innerHTML;
  assert.equal((rows.match(/<tr>/g) || []).length, 6);
  assert.match(rows, /&lt;img/); assert.doesNotMatch(rows, /<img/);
  assert.match(ui.nodes.get('artifactMetrics').innerHTML, /&lt;svg/);
  assert.match(rows, /Not measurable \(0 \/ 0\)/);
  assert.match(rows, /Missing attribute/);
  assert.match(ui.nodes.get('artifactSignature').textContent, /lurebench verify-trial-slices/);
  assert.match(ui.nodes.get('artifactState').className, /neutral/);
  ui.context.bad = {size: 1, arrayBuffer: async () => Buffer.from('{')};
  await ui.run('exploreEvidence(bad)');
  assert.equal(ui.nodes.get('artifactGroups').hidden, true);
  assert.equal(ui.nodes.get('artifactGroupRows').innerHTML, '');
  assert.equal(ui.nodes.get('evidenceResult').style.display, 'none');
  await ui.run('exploreEvidence(file)');
  const other = fs.readFileSync(path.join(__dirname, 'fixtures/trial-report.json'));
  ui.context.other = {size: other.length, arrayBuffer: async () => other};
  await ui.run('exploreEvidence(other)');
  assert.equal(ui.nodes.get('artifactGroups').hidden, true);
  assert.equal(ui.nodes.get('artifactGroupRows').innerHTML, '');
  assert.equal(ui.nodes.get('artifactTrials').hidden, false);
  assert.equal(ui.requests.length, 0);
});

test('group comparison renders every category safely and clears all tables on replacement', async () => {
  const ui = mount(require('../lurescope/static/evidence-explorer.js'));
  const report = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/trial-slice-comparison.json')));
  report.groups[0].value = '<img src=x onerror=alert(1)>';
  report.overall.candidate.detector.name = '<svg onload=alert(1)>';
  const payload = Buffer.from(JSON.stringify(report));
  ui.context.file = {size: payload.length, arrayBuffer: async () => payload};
  await ui.run('exploreEvidence(file)');
  assert.equal(ui.nodes.get('evidenceErr').textContent, '');
  assert.equal(ui.nodes.get('artifactComparisons').hidden, false);
  assert.equal(ui.nodes.get('artifactGroups').hidden, true);
  for (const [name, n] of [['artifactComparisonRows', 7], ['artifactPatternRows', 63], ['artifactFrequencyRows', 35]]) {
    const html = ui.nodes.get(name).innerHTML;
    assert.equal((html.match(/<tr>/g) || []).length, n);
    assert.match(html, /&lt;img/); assert.doesNotMatch(html, /<img/);
    assert.match(html, /Missing attribute/);
  }
  assert.match(ui.nodes.get('artifactMetrics').innerHTML, /&lt;svg/);
  assert.match(ui.nodes.get('artifactComparisonRows').innerHTML, /Not measurable/);
  assert.match(ui.nodes.get('artifactSignature').textContent, /verify-trial-slice-comparison/);
  assert.match(ui.nodes.get('artifactState').className, /neutral/);
  ui.nodes.get('artifactPatternDetails').open = true;
  ui.context.bad = {size: 1, arrayBuffer: async () => Buffer.from('{')};
  await ui.run('exploreEvidence(bad)');
  assert.equal(ui.nodes.get('artifactComparisons').hidden, true);
  assert.equal(ui.nodes.get('artifactPatternDetails').open, false);
  for (const name of ['artifactComparisonRows', 'artifactPatternRows', 'artifactFrequencyRows']) assert.equal(ui.nodes.get(name).innerHTML, '');
  await ui.run('exploreEvidence(file)');
  const other = fs.readFileSync(path.join(__dirname, 'fixtures/trial-slice-report.json'));
  ui.context.other = {size: other.length, arrayBuffer: async () => other};
  await ui.run('exploreEvidence(other)');
  assert.equal(ui.nodes.get('artifactComparisons').hidden, true);
  assert.equal(ui.nodes.get('artifactGroups').hidden, false);
  assert.equal(ui.requests.length, 0);
});

const labelSections = ['artifactLabels', 'artifactLabelCounts', 'artifactLabelRates',
  'artifactLabelCoverage', 'artifactLabelPairs'];
const labelRows = ['artifactLabelCountRows', 'artifactLabelRateRows',
  'artifactLabelCoverageRows', 'artifactLabelPairRows'];
const labelPayload = name => fs.readFileSync(path.join(__dirname, `fixtures/${name}.json`));
const localFile = payload => ({size: payload.length, arrayBuffer: async () => payload});

test('real reference counts retain all review pairs privately without displaying case IDs', async () => {
  const ui = mount(require('../lurescope/static/evidence-explorer.js'));
  const report = JSON.parse(labelPayload('label-sensitivity'));
  report.analysis.cases[0].id = '<img src=x onerror=alert(1)>private-case-identifier';
  ui.context.file = localFile(Buffer.from(JSON.stringify(report)));
  await ui.run('exploreEvidence(file)');
  assert.equal(ui.nodes.get('evidenceErr').textContent, '');
  assert.equal(ui.nodes.get('artifactLabels').hidden, false);
  assert.equal(ui.nodes.get('artifactLabelRates').hidden, true);
  for (const [name, n] of [['artifactLabelCountRows', 2], ['artifactLabelCoverageRows', 5],
    ['artifactLabelPairRows', 16]]) {
    assert.equal((ui.nodes.get(name).innerHTML.match(/<tr>/g) || []).length, n);
  }
  assert.match(ui.nodes.get('artifactLabelPairRows').innerHTML, /unreviewed\/unreviewed/);
  assert.match(ui.nodes.get('artifactLabelCoverageRows').innerHTML, /Unreviewed/);
  assert.equal(ui.nodes.get('artifactState').textContent, 'Reported / unverified');
  assert.match(ui.nodes.get('artifactState').className, /neutral/);
  assert.match(ui.nodes.get('artifactSignature').textContent, /verify-label-sensitivity/);
  for (const node of ui.nodes.values()) {
    assert.doesNotMatch(String(node.innerHTML) + String(node.textContent), /private-case-identifier|<img/);
  }
  assert.equal(ui.requests.length, 0);
  assert.deepEqual(ui.downloads, []);
});

test('real conditional rates retain exact fractions, all warnings and independent count review', async () => {
  const ui = mount(require('../lurescope/static/evidence-explorer.js'));
  ui.context.file = localFile(labelPayload('label-rates'));
  await ui.run('exploreEvidence(file)');
  assert.equal(ui.nodes.get('evidenceErr').textContent, '');
  assert.equal(ui.nodes.get('artifactLabelRates').hidden, false);
  assert.equal((ui.nodes.get('artifactLabelRateRows').innerHTML.match(/<tr>/g) || []).length, 4);
  assert.equal((ui.nodes.get('artifactLabelCountRows').innerHTML.match(/<tr>/g) || []).length, 2);
  assert.match(ui.nodes.get('artifactLabelRateRows').innerHTML, /-3\/4/);
  assert.match(ui.nodes.get('artifactLabelRateRows').innerHTML, /\+1\/4/);
  assert.match(ui.nodes.get('artifactLabelRateRows').innerHTML, /required.*optional.*excluded/);
  assert.match(ui.nodes.get('artifactWarnings').innerHTML, /always-absent classes are undefined/);
  assert.match(ui.nodes.get('artifactWarnings').innerHTML, /stored-label results can fall outside/);
  assert.match(ui.nodes.get('artifactSignature').textContent, /verify-label-rates/);
  assert.equal(ui.requests.length, 0);
});

test('all new label cells escape presentation strings without creating HTML', async () => {
  const explorer = require('../lurescope/static/evidence-explorer.js');
  const summary = explorer.parseArtifact(labelPayload('label-rates').toString());
  for (const key of ['labelCounts', 'labelRates', 'labelCoverage', 'labelPairs']) {
    for (const row of summary[key]) for (const field of Object.keys(row)) {
      row[field] = '<svg onload=alert(1)>"&';
    }
  }
  const ui = mount({parseArtifact: () => summary});
  ui.context.file = localFile(Buffer.from('{}'));
  await ui.run('exploreEvidence(file)');
  for (const name of labelRows) {
    assert.match(ui.nodes.get(name).innerHTML, /&lt;svg/);
    assert.doesNotMatch(ui.nodes.get(name).innerHTML, /<svg/);
  }
  assert.equal(ui.requests.length, 0);
});

for (const replacement of ['clear', 'malformed', 'unsupported', 'utf8', 'oversized', 'other']) {
  test(`reference evidence tables clear completely after ${replacement} input`, async () => {
    const ui = mount(require('../lurescope/static/evidence-explorer.js'));
    ui.context.file = localFile(labelPayload('label-rates'));
    await ui.run('exploreEvidence(file)');
    assert.equal(ui.nodes.get('artifactLabels').hidden, false);
    const replacements = {
      clear: null, malformed: localFile(Buffer.from('{')),
      unsupported: localFile(Buffer.from('{"schema":"unknown"}')),
      utf8: localFile(Buffer.from([255])),
      oversized: {size: 8 * 1024 * 1024 + 1, arrayBuffer: () => assert.fail('oversized file read')},
      other: localFile(labelPayload('trial-report')),
    };
    ui.context.replacement = replacements[replacement];
    await ui.run('exploreEvidence(replacement)');
    for (const name of labelSections) assert.equal(ui.nodes.get(name).hidden, true, name);
    for (const name of labelRows) assert.equal(ui.nodes.get(name).innerHTML, '', name);
    assert.equal(ui.nodes.get('evidenceResult').style.display, replacement === 'other' ? 'block' : 'none');
    assert.equal(ui.requests.length, 0);
  });
}

for (const failure of [false, true]) {
  test(`superseded reference-rate upload cannot replace current counts (${failure ? 'failure' : 'success'})`, async () => {
    const ui = mount(require('../lurescope/static/evidence-explorer.js')), delayed = deferred();
    const rates = labelPayload('label-rates');
    ui.context.old = {size: rates.length, arrayBuffer: () => delayed.promise};
    const pending = ui.run('exploreEvidence(old)');
    ui.context.latest = localFile(labelPayload('label-sensitivity'));
    await ui.run('exploreEvidence(latest)');
    if (failure) delayed.reject(new Error('private stale failure'));
    else delayed.resolve(rates);
    await pending;
    assert.equal(ui.nodes.get('evidenceErr').textContent, '');
    assert.equal(ui.nodes.get('artifactLabels').hidden, false);
    assert.equal(ui.nodes.get('artifactLabelRates').hidden, true);
    assert.equal(ui.nodes.get('artifactLabelRateRows').innerHTML, '');
    assert.match(ui.nodes.get('artifactSignature').textContent, /verify-label-sensitivity/);
    assert.equal(ui.requests.length, 0);
  });
}

test('editing message invalidates in-flight scoring and hides old results', async () => {
  const ui = mount();
  const pending = ui.run('analyze()');
  ui.nodes.get('text').value = 'different input';
  ui.nodes.get('text').listeners.input();
  ui.requests[0].respond(score(.99));
  await pending;
  assert.equal(ui.nodes.get('scoreResult').style.display, 'none');
  assert.equal(ui.nodes.get('scoreEmpty').style.display, 'block');
  assert.equal(ui.nodes.get('scoreBtn').disabled, false);
  assert.equal(ui.nodes.get('scoreErr').textContent, '');
});

test('older scoring responses and errors cannot overwrite newer results', async () => {
  for (const fail of [false, true]) {
    const ui = mount();
    const old = ui.run('analyze()');
    const latest = ui.run('analyze()');
    ui.requests[1].respond(score(.1));
    await latest;
    if (fail) ui.requests[0].reject(new Error('old failure'));
    else ui.requests[0].respond(score(.99));
    await old;
    assert.equal(ui.nodes.get('verdict').textContent, 'LIKELY BENIGN');
    assert.equal(ui.nodes.get('scoreErr').textContent, '');
  }
});

test('attack selection changes reject an in-flight old experiment', async () => {
  const ui = mount();
  const pending = ui.run('attack()');
  ui.nodes.get('attack').listeners.change();
  ui.requests[0].respond({});
  await pending;
  assert.equal(ui.nodes.get('attackResult').style.display, 'none');
  assert.equal(ui.nodes.get('attackErr').textContent, '');
});

test('slow file reading does not send a superseded email to the API', async () => {
  const ui = mount(), oldRead = deferred();
  ui.context.oldFile = {name: 'old.eml', size: 10, arrayBuffer: () => oldRead.promise};
  ui.context.newFile = {name: 'new.eml', size: 10, arrayBuffer: async () => Buffer.from('new raw email')};
  const old = ui.run('triageFile(oldFile)');
  const latest = ui.run('triageFile(newFile)');
  await tick();
  assert.equal(ui.requests.length, 1);
  assert.equal(Buffer.from(JSON.parse(ui.requests[0].options.body).raw_email_base64, 'base64').toString(), 'new raw email');
  ui.requests[0].respond(triage('new subject'));
  await latest;
  oldRead.resolve(Buffer.from('old raw email'));
  await old;
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.nodes.get('triageSubject').textContent, 'new subject');
});

test('proof download remains bound to the triaged email and detector', async () => {
  const ui = mount();
  ui.context.file = {name: 'reviewed.eml', size: 10, arrayBuffer: async () => Buffer.from('reviewed message')};
  const pending = ui.run('triageFile(file)');
  await tick();
  ui.requests[0].respond(triage('reviewed subject'));
  await pending;
  const proof = ui.run('downloadProof()');
  assert.equal(JSON.parse(ui.requests[1].options.body).detector, 'heuristic-v0');
  ui.requests[1].respond({schema_version: 1});
  await proof;
  assert.deepEqual(ui.downloads, ['reviewed.lureproof.json']);
});

test('API file intake and proof use exact original bytes, including invalid UTF-8', async () => {
  const ui = mount();
  const original = Buffer.from([0x00, 0x41, 0xff, 0x80, 0x0d, 0x0a]);
  ui.context.file = {name: 'bytes.eml', size: original.length, arrayBuffer: async () => original};
  const pending = ui.run('triageFile(file)');
  await tick();
  const request = JSON.parse(ui.requests[0].options.body);
  assert.equal(request.raw_email, undefined);
  assert.deepEqual(Buffer.from(request.raw_email_base64, 'base64'), original);
  ui.requests[0].respond(triage('byte-preserved message'));
  await pending;
  const proof = ui.run('downloadProof()');
  assert.equal(JSON.parse(ui.requests[1].options.body).raw_email_base64, request.raw_email_base64);
  ui.requests[1].respond({schema_version: 1});
  await proof;
});

test('late triage response cannot replace a newer email assessment', async () => {
  const ui = mount();
  ui.context.first = {name: 'first.eml', size: 10, arrayBuffer: async () => Buffer.from('first raw')};
  ui.context.second = {name: 'second.eml', size: 10, arrayBuffer: async () => Buffer.from('second raw')};
  const first = ui.run('triageFile(first)');
  await tick();
  const second = ui.run('triageFile(second)');
  await tick();
  ui.requests[1].respond(triage('second subject'));
  await second;
  ui.requests[0].respond(triage('first subject'));
  await first;
  assert.equal(ui.nodes.get('triageSubject').textContent, 'second subject');
  assert.equal(ui.run('currentEmail.name'), 'second.eml');
});

test('clearing an evidence selection suppresses its delayed parse and errors', async () => {
  const ui = mount(), read = deferred();
  ui.context.file = {size: 10, arrayBuffer: () => read.promise};
  const old = ui.run('exploreEvidence(file)');
  await ui.run('exploreEvidence(null)');
  read.resolve(Buffer.from('invalid JSON must never be parsed'));
  await old;
  assert.equal(ui.nodes.get('evidenceErr').textContent, '');
  assert.equal(ui.nodes.get('evidenceResult').style.display, 'none');
});

test('evidence intake rejects invalid UTF-8 before the display parser', async () => {
  const ui = mount();
  let parsed = false;
  ui.context.window.LureScopeEvidence.parseArtifact = () => { parsed = true; return {}; };
  ui.context.file = {size: 1, arrayBuffer: async () => Buffer.from([255])};
  await ui.run('exploreEvidence(file)');
  assert.equal(parsed, false);
  assert.equal(ui.nodes.get('evidenceResult').style.display, 'none');
  assert.match(ui.nodes.get('evidenceErr').textContent, /encoded data/i);
  assert.equal(ui.requests.length, 0);
});

test('changing detector suppresses a delayed proof instead of downloading it under new context', async () => {
  const ui = mount();
  ui.context.file = {name: 'first.eml', size: 10, arrayBuffer: async () => Buffer.from('first raw')};
  const triaged = ui.run('triageFile(file)');
  await tick();
  ui.requests[0].respond(triage('first'));
  await triaged;
  const proof = ui.run('downloadProof()');
  ui.nodes.get('detector').value = 'tfidf-logreg';
  ui.nodes.get('detector').listeners.change();
  ui.requests[1].respond({schema_version: 1});
  await proof;
  assert.deepEqual(ui.downloads, []);
  assert.equal(ui.nodes.get('proofActions').style.display, 'none');
  assert.equal(ui.nodes.get('triageResult').style.display, 'none');
});
