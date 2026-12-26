"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const {mount, score, triage, tick} = require('./workbench_fixture.cjs');

const manual = {search: '?standalone=1'};
const pages = {protocol: 'https:', hostname: 'demo.github.io', origin: 'https://demo.github.io'};
const direct = {protocol: 'file:', hostname: '', origin: 'null'};
const capabilities = () => ({detectors: ['heuristic-v0'], default_detector: 'heuristic-v0',
  attacks: [], defenses: []});

async function mountLocal(t, location, engine) {
  const ui = mount(undefined, {location, engine, pending: true});
  // The fixture records capabilities separately. An available API must go unused.
  const json = t.mock.fn(async () => capabilities());
  ui.capabilities.resolve({ok: true, json});
  t.after(() => {
    assert.equal(json.mock.callCount(), 0);
    assert.deepEqual(ui.requests.map(request => request.route), []);
    assert.deepEqual(ui.downloads, []);
  });
  await tick();
  return ui;
}

function select(node, name, content) {
  const bytes = Buffer.from(content);
  node.files = [{name, size: bytes.length, arrayBuffer: async () => bytes}];
  node.listeners.change({target: node});
}

for (const [mode, location] of [['?standalone=1', manual], ['github.io', pages]]) {
  test(`${mode}: demos, explicit actions and file previews stay in the browser`, async t => {
    const scored = [], previews = [], opened = [];
    const ui = await mountLocal(t, location, {
      loadModel: async () => {}, capabilities,
      scoreMessage(text) { scored.push(text); return score(.1); },
      attackMessage(text) { return {original: text, attacked: text, clean_probability: .1,
        attacked_probability: .1, threshold: .5}; },
      triageEmail(raw) { previews.push(raw); return triage('Synthetic preview'); },
    });
    const node = id => ui.nodes.get(id);
    ui.context.window.open = url => opened.push(url);
    for (const label of [node('processingMode'), node('processingNote')]) {
      assert.notEqual(label.hidden, true);
      assert.notEqual(label.style.display, 'none');
    }
    assert.match(node('processingMode').textContent, /browser only/i);
    assert.match(node('processingNote').textContent, /(?:text|message).*email.*stay in this tab/i);

    assert.deepEqual(scored, [node('text').value]);
    ui.sampleButtons[0].listeners.click();
    const sample = node('text').value;
    assert.notEqual(sample, scored[0]);
    node('detector').listeners.change();
    node('text').value = 'Synthetic private message';
    node('text').listeners.input();
    node('scoreBtn').listeners.click();
    node('attackBtn').listeners.click();
    await tick();
    assert.deepEqual(scored.slice(1), [sample, sample, node('text').value]);
    assert.equal(node('cleanText').textContent, node('text').value);

    const raw = 'Subject: Synthetic preview\r\n\r\nSynthetic body';
    select(node('emailFile'), 'synthetic.eml', raw);
    select(node('evidenceFile'), 'synthetic.json', JSON.stringify({title: 'Synthetic report',
      metrics: [], bindings: [], privacy: [], warnings: [], signature: {label: 'Synthetic'}}));
    await tick();
    assert.deepEqual(previews, [raw]);
    assert.equal(node('triageBtn').hidden, true);
    assert.equal(node('triageResult').style.display, 'block');
    assert.equal(node('triageSubject').textContent, 'Synthetic preview');
    assert.equal(node('artifactTitle').textContent, 'Synthetic report');
    assert.deepEqual(opened, []);
    node('proofBtn').listeners.click();
    await tick();
    assert.deepEqual(opened, ['https://github.com/immu4989/lurescope#quickstart']);
  });
}

for (const [mode, location] of [['missing engine', manual], ['failed load', pages], ['direct file', direct]]) {
  test(`${mode}: no fallback to the API, even on interaction`, async t => {
    const loadModel = t.mock.fn(async () => { throw new Error('Synthetic load failure'); });
    const ui = await mountLocal(t, location, location === manual ? undefined : {loadModel});
    assert.equal(loadModel.mock.callCount(), location === pages ? 1 : 0);
    assert.match(ui.nodes.get('processingMode').textContent, /unavailable/i);
    assert.match(ui.nodes.get('processingNote').textContent, /no message or email has been sent/i);
    assert.equal(ui.run('engineReady'), false);
    ui.sampleButtons[0].listeners.click();
    ui.nodes.get('detector').listeners.change();
    ui.nodes.get('scoreBtn').listeners.click();
    ui.nodes.get('attackBtn').listeners.click();
    select(ui.nodes.get('emailFile'), 'synthetic.eml', 'Synthetic private email');
    ui.nodes.get('triageBtn').listeners.click();
    await tick();
    assert.equal(ui.run('engineReady'), false);
  });
}
