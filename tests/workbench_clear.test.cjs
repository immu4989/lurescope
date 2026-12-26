"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const {mount, score, triage, tick, deferred} = require('./workbench_fixture.cjs');

const message = 'private-fixture-message';
const mail = Buffer.from('Subject: private-fixture-subject\r\n\r\n' + message);
const report = Buffer.from(JSON.stringify({
  title: 'private-fixture-report', description: 'private-fixture-description',
  metrics: [{label: 'Detector', value: 'private-fixture-metric'}],
  trials: [{trial: 'private-fixture-row'}],
  bindings: [{label: 'File', value: 'private-fixture-binding'}],
  privacy: ['private-fixture-privacy'], warnings: ['private-fixture-warning'],
  signature: {label: 'private-fixture-signature'},
}));
const results = {
  score: {...score(.87), signals: ['private-fixture-term'], policy_id: 'private-fixture-policy'},
  attack: {original: message, attacked: 'private-fixture-variant', defended_text: 'private-fixture-copy',
    clean_probability: .87, attacked_probability: .82, defended_probability: .86,
    threshold: .5, clean_flagged: true, defense: 'synthetic'},
  'triage/email': {...triage('private-fixture-subject'), from_address: 'private-fixture-sender@example.test',
    evidence: [{severity: 'low', title: 'Review', detail: 'private-fixture-detail'}],
    recommended_action: 'private-fixture-action'},
};

const capabilities = () => ({
  detectors: ['heuristic-v0'], attacks: [], defenses: [], default_detector: 'heuristic-v0',
});

async function api() {
  const ui = mount(undefined, {pending: true});
  ui.capabilities.resolve({ok: true, json: async () => capabilities()});
  await tick();
  return ui;
}

function select(input, name, bytes, read) {
  const file = {name, size: bytes.length, reads: 0,
    async arrayBuffer() { this.reads++; return read ? read.promise : bytes; }};
  input.files = [file];
  input.listeners.change({target: input});
  return file;
}

function assertCleared(ui) {
  const node = id => ui.nodes.get(id);
  assert.equal(node('text').value, '');
  for (const id of ['emailFile', 'evidenceFile']) {
    assert.equal(node(id).value, '', id);
    assert.equal(node(id).files.length, 0, id);
  }
  assert.equal(node('triageBtn').disabled, true);
  assert.equal(ui.run('currentEmail'), null);
  assert.equal(node('scoreEmpty').style.display, 'block');
  assert.equal(ui.nodes.get('verdict').className, 'verdict');
  assert.equal(ui.nodes.get('riskTier').className, 'risk');
  assert.equal(ui.nodes.get('bigVerdict').className, 'outcome neutral');
  for (const id of ['cleanP', 'attP', 'defP', 'probVal', 'triageScore']) {
    assert.equal(ui.nodes.get(id).style.color, '');
  }
  for (const id of ['scoreResult', 'attackResult', 'triageResult', 'proofActions', 'evidenceResult']) {
    assert.equal(node(id).style.display, 'none', id);
  }
  for (const id of ['scoreErr', 'attackErr', 'triageErr', 'proofStatus', 'evidenceErr', 'fileState',
    'verdict', 'cleanP', 'attP', 'defP', 'bigVerdict', 'riskTier', 'triageScore']) {
    assert.equal(node(id).textContent, '', id);
  }
  assert.equal(node('probVal').innerHTML, '');
  // Hidden descendants can still retain message fragments, filenames and report rows.
  for (const [id, element] of ui.nodes) {
    for (const key of ['value', 'textContent', 'innerHTML']) {
      assert.doesNotMatch(String(element[key]), /private-fixture-/, id + '.' + key);
    }
  }
  assert.deepEqual(ui.downloads, []);
}

test('Clear removes a sample and discards an unsubmitted email selection', async () => {
  const ui = await api();
  ui.sampleButtons[0].listeners.click();
  assert.equal(ui.nodes.get('text').value, ui.run('samples.benign'));
  const staged = select(ui.nodes.get('emailFile'), 'private-fixture-staged.eml', mail);
  assert.match(ui.nodes.get('fileState').textContent, /private-fixture-staged/);
  const button = ui.nodes.get('triageBtn');
  assert.equal(button.disabled, false);
  ui.nodes.get('clearPrivate').listeners.click();
  assertCleared(ui);
  button.listeners.click();
  await tick();
  assert.equal(staged.reads, 0);
  assert.equal(ui.requests.length, 0);
});

async function startReview(ui, evidenceRead) {
  const node = id => ui.nodes.get(id);
  node('text').value = message;
  node('text').listeners.input();
  node('scoreBtn').listeners.click();
  node('attackBtn').listeners.click();
  select(node('emailFile'), 'private-fixture-mail.eml', mail);
  node('triageBtn').listeners.click();
  const evidence = select(node('evidenceFile'), 'private-fixture-data.json', report, evidenceRead);
  await tick();
  assert.equal(evidence.reads, 1);
  assert.deepEqual(ui.requests.map(request => request.route).sort(), Object.keys(results).sort());
}

test('Clear scrubs rendered results and invalidates an in-flight proof download', async () => {
  const ui = await api(), node = id => ui.nodes.get(id);
  await startReview(ui);
  for (const request of ui.requests) request.respond(results[request.route]);
  await tick();
  for (const id of ['scoreResult', 'attackResult', 'triageResult', 'evidenceResult']) {
    assert.equal(node(id).style.display, 'block', id);
  }
  for (const id of ['signals', 'cleanText', 'attText', 'defText', 'triageSubject', 'triageSender',
    'triageEvidence', 'triageAction', 'artifactTitle', 'artifactMetrics', 'artifactTrialRows']) {
    assert.match(node(id).textContent + node(id).innerHTML, /private-fixture-/, id);
  }
  assert.equal(node('proofActions').style.display, 'flex');
  node('proofBtn').listeners.click();
  await tick();
  const proof = ui.requests.at(-1);
  assert.equal(proof.route, 'proof/email');
  node('clearPrivate').listeners.click();
  assertCleared(ui);
  proof.respond({schema_version: 1});
  await tick();
  assertCleared(ui);
  node('proofBtn').listeners.click();
  await tick();
  assert.equal(ui.requests.length, 4, 'cleared email cannot be reused for proof');
});

for (const failure of [false, true]) {
  test(`Clear suppresses late score, comparison, triage and evidence ${failure ? 'errors' : 'results'}`, async () => {
    const ui = await api(), read = deferred();
    await startReview(ui, read);
    ui.nodes.get('clearPrivate').listeners.click();
    assertCleared(ui);
    for (const request of ui.requests) {
      if (failure) request.reject(new Error('private-fixture-error'));
      else request.respond(results[request.route]);
    }
    if (failure) read.reject(new Error('private-fixture-read-error'));
    else read.resolve(report);
    await tick();
    assertCleared(ui);
  });
}

test('Clear during a file read prevents submission of the discarded email', async () => {
  const ui = await api(), read = deferred();
  const file = select(ui.nodes.get('emailFile'), 'private-fixture-reading.eml', mail, read);
  ui.nodes.get('triageBtn').listeners.click();
  await tick();
  assert.equal(file.reads, 1);
  ui.nodes.get('clearPrivate').listeners.click();
  read.resolve(mail);
  await tick();
  assert.equal(ui.requests.length, 0);
  assertCleared(ui);
});

test('Clear before standalone readiness prevents a delayed demo result', async () => {
  const ready = deferred();
  const ui = mount(undefined, {pending: true, location: {search: '?standalone=1'}, engine: {
    loadModel: () => ready.promise, capabilities, scoreMessage: () => results.score,
  }});
  ui.nodes.get('clearPrivate').listeners.click();
  ready.resolve();
  await tick();
  assert.equal(ui.nodes.get('scoreBtn').disabled, false);
  assert.equal(ui.nodes.get('text').value, '');
  assert.equal(ui.nodes.get('scoreResult').style.display, 'none');
  assert.equal(ui.nodes.get('signals').innerHTML, '');
  assert.equal(ui.nodes.get('scoreErr').textContent, '');
  assert.equal(ui.requests.length, 0);
});
