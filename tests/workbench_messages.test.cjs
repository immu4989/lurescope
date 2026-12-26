"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const {mount, score, tick} = require('./workbench_fixture.cjs');

async function ready(ui) {
  ui.capabilities.resolve({ok: true, json: async () => ({
    detectors: ['heuristic-v0', 'tfidf-logreg'], default_detector: 'heuristic-v0',
    attacks: [], defenses: [],
  })});
  await tick();
  assert.equal(ui.nodes.get('scoreBtn').disabled, false);
  assert.equal(ui.requests.length, 0, 'API startup must not submit a message');
}

test('delayed API readiness identifies the destination without submitting a draft', async () => {
  const origin = 'https://workbench.test:8443';
  const ui = mount(undefined, {pending: true, location: {origin, hostname: 'workbench.test', protocol: 'https:'}});
  const text = ui.nodes.get('text');
  text.value = 'Synthetic draft typed while loading';
  text.listeners.input();
  await tick();
  assert.equal(ui.requests.length, 0);
  await ready(ui);
  assert.equal(text.value, 'Synthetic draft typed while loading');
  const note = ui.nodes.get('processingNote').textContent;
  assert.match(note, /\bAPI\b/i);
  assert.ok(note.includes(origin), 'show the API origin including its port');
});

test('API sample, detector and text edits stay local until one explicit score click', async () => {
  const ui = mount(undefined, {pending: true});
  await ready(ui);
  const text = ui.nodes.get('text'), detector = ui.nodes.get('detector');
  ui.sampleButtons.find(button => button.dataset.sample === 'benign').listeners.click();
  assert.equal(text.value, ui.run('samples.benign'));
  await tick();
  assert.equal(ui.requests.length, 0, 'sample selection');

  const message = 'Synthetic review notes\nUpdate: "Thursday"';
  text.value = message;
  text.listeners.input();
  await tick();
  assert.equal(ui.requests.length, 0, 'typing');
  detector.value = 'tfidf-logreg';
  detector.listeners.change();
  await tick();
  assert.equal(ui.requests.length, 0, 'detector change');

  const button = ui.nodes.get('scoreBtn');
  assert.equal(button.disabled, false);
  button.listeners.click();
  await tick();
  assert.equal(ui.requests.length, 1);
  const {route, options, respond} = ui.requests[0];
  assert.equal(route, 'score');
  assert.equal(options.method, 'POST');
  assert.deepEqual(JSON.parse(options.body), {text: message, detector: 'tfidf-logreg'});
  assert.equal(options.mode, 'same-origin');
  assert.equal(options.redirect, 'error');
  assert.equal(options.cache, 'no-store');
  assert.equal(options.referrerPolicy, 'no-referrer');
  respond({...score(.1), detector: 'tfidf-logreg'});
  await tick();
  assert.equal(ui.nodes.get('scoreResult').style.display, 'block');
  assert.equal(ui.requests.length, 1);
});
