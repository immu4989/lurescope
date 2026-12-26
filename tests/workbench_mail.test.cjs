"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const {mount, triage, tick, deferred} = require('./workbench_fixture.cjs');

const detector = 'heuristic-v0';
const bytes = Buffer.from('Subject: synthetic\r\n\r\nTest mail');

async function api() {
  const ui = mount(undefined, {pending: true});
  ui.capabilities.resolve({ok: true, json: async () => ({
    detectors: [detector], attacks: [], defenses: [], default_detector: detector,
  })});
  await tick();
  return ui;
}

function select(ui, name = 'review.eml', data = bytes) {
  const input = ui.nodes.get('emailFile');
  const file = {name, size: bytes.length, reads: 0, async arrayBuffer() { this.reads++; return data; }};
  input.files = [file];
  input.listeners.change({target: input});
  return file;
}

async function clickPost(ui, stage) {
  const button = ui.nodes.get(`${stage}Btn`);
  assert.equal(button.disabled, false);
  button.listeners.click();
  await tick();
  assert.equal(ui.requests.length, stage === 'triage' ? 1 : 2);
  const request = ui.requests.at(-1);
  assert.equal(request.route, `${stage}/email`);
  const {method, mode, redirect, cache, referrerPolicy} = request.options;
  assert.deepEqual({method, mode, redirect, cache, referrerPolicy}, {
    method: 'POST', mode: 'same-origin', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
  });
  const body = {detector, raw_email_base64: bytes.toString('base64')};
  if (stage === 'proof') body.privacy_profile = 'salted-commitment';
  assert.deepEqual(JSON.parse(request.options.body), body);
  return request;
}

test('API selection reads nothing; separate clicks authorize same-origin triage and proof', async () => {
  const ui = await api();
  const file = select(ui);
  await tick();
  assert.equal(file.reads, 0);
  assert.equal(ui.requests.length, 0);
  const review = await clickPost(ui, 'triage');
  assert.equal(file.reads, 1);
  review.respond(triage('reviewed'));
  await tick();
  assert.equal(ui.nodes.get('triageSubject').textContent, 'reviewed');
  assert.equal(ui.requests.length, 1);
  assert.deepEqual(ui.downloads, []);
  const proof = await clickPost(ui, 'proof');
  proof.respond({schema_version: 1});
  await tick();
  assert.equal(ui.requests.length, 2);
  assert.deepEqual(ui.downloads, ['lurescope.lureproof.json']);
});

test('triage failure keeps a manual retry without exposing the error or source filename in proof', async () => {
  const ui = await api();
  const file = select(ui, 'private-address@example.test.eml');
  const request = await clickPost(ui, 'triage');
  request.reject(new Error('private-response'));
  await tick();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.nodes.get('triageBtn').hidden, false);
  assert.doesNotMatch(ui.nodes.get('triageErr').textContent, /private-response/);
  assert.match(ui.nodes.get('fileState').textContent, /may have reached/);
  ui.nodes.get('triageBtn').listeners.click();
  await tick();
  assert.equal(file.reads, 2);
  ui.requests[1].respond(triage('retry'));
  await tick();
  ui.nodes.get('proofBtn').listeners.click();
  await tick();
  ui.requests[2].respond({payloadType: 'synthetic'});
  await tick();
  assert.deepEqual(ui.downloads, ['lurescope.lureproof.dsse.json']);
});

test('replacing mail mid-read sends neither the old file nor its unconfirmed replacement', async () => {
  const ui = await api(), read = deferred();
  const old = select(ui, 'old.eml', read.promise);
  ui.nodes.get('triageBtn').listeners.click();
  await tick();
  assert.equal(old.reads, 1);
  const next = select(ui, 'next.eml');
  read.resolve(bytes);
  await tick();
  assert.equal(next.reads, 0);
  assert.equal(ui.requests.length, 0);
  assert.equal(ui.nodes.get('triageBtn').disabled, false);
});

for (const change of ['file', 'detector']) {
  for (const stage of ['triage', 'proof']) {
    test(`changing ${change} invalidates pending ${stage} without resubmission`, async () => {
      const ui = await api();
      select(ui);
      let pending = await clickPost(ui, 'triage');
      if (stage === 'proof') {
        pending.respond(triage('previous subject'));
        await tick();
        pending = await clickPost(ui, 'proof');
      }
      if (change === 'file') select(ui, 'replacement.eml');
      else {
        const engine = ui.nodes.get('detector');
        engine.value = 'tfidf-logreg';
        engine.listeners.change();
      }
      pending.respond(stage === 'proof' ? {schema_version: 1} : triage('previous subject'));
      await tick();
      assert.equal(ui.nodes.get('triageResult').style.display, 'none');
      assert.equal(ui.nodes.get('proofActions').style.display, 'none');
      if (stage === 'triage') assert.notEqual(ui.nodes.get('triageSubject').textContent, 'previous subject');
      ui.nodes.get('proofBtn').listeners.click();
      await tick();
      assert.equal(ui.requests.length, stage === 'proof' ? 2 : 1);
      assert.deepEqual(ui.downloads, []);
    });
  }
}
