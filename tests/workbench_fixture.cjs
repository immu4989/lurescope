"use strict";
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

function element() {
  return {
    value: '', textContent: '', innerHTML: '', style: {}, disabled: false, listeners: {},
    addEventListener(name, callback) { this.listeners[name] = callback; },
    focus() {},
  };
}

function mount(evidence = {parseArtifact: raw => JSON.parse(raw)}, options = {}) {
  const html = fs.readFileSync(path.join(__dirname, '../lurescope/static/index.html'), 'utf8');
  const nodes = new Map();
  for (const match of html.matchAll(/id="([^"]+)"/g)) nodes.set(match[1], element());
  const sampleButtons = [{...element(), dataset: {sample: 'benign'}}];
  for (const id of ['emailFile', 'evidenceFile']) {
    const input = nodes.get(id);
    input.files = [];
    // Browsers also drop the selected files when a file input is cleared.
    Object.defineProperty(input, 'value', {
      get() { return this.files[0]?.name || ''; },
      set(value) { if (value === '') this.files = []; },
    });
  }
  nodes.get('text').value = 'synthetic current message';
  nodes.get('detector').value = 'heuristic-v0';
  const requests = [], downloads = [];
  const capabilities = deferred();
  const context = vm.createContext({URLSearchParams, Blob, TextDecoder, btoa,
    URL: {createObjectURL: () => 'blob:synthetic', revokeObjectURL() {}},
    window: {location: {search: '', hostname: 'localhost', protocol: 'http:',
      origin: 'http://localhost', ...options.location},
      LureScopeBrowser: options.engine, LureScopeEvidence: evidence},
    document: {
      getElementById(id) { assert.ok(nodes.has(id), `unknown DOM ID: ${id}`); return nodes.get(id); },
      querySelectorAll(selector) { return selector === '[data-sample]' ? sampleButtons : []; },
      body: {appendChild() {}},
      createElement() { return {click() { downloads.push(this.download); }, remove() {}}; },
    },
    fetch(route, options) {
      if (route === 'capabilities') return capabilities.promise;
      const pending = deferred();
      requests.push({route, options, ...pending,
        respond(data) { pending.resolve({ok: true, json: async () => data}); }});
      return pending.promise;
    },
  });
  const script = html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
  vm.runInContext(script, context);
  if (!options.pending) vm.runInContext('engineReady = true', context);
  return {nodes, requests, downloads, context, capabilities, sampleButtons,
    run: code => vm.runInContext(code, context)};
}

const score = probability => ({fraud_probability: probability, threshold: .5,
  label: probability >= .5 ? 'fraud' : 'benign', detector: 'heuristic-v0', signals: []});
const triage = subject => ({risk_tier: 'low', subject, from_address: 'synthetic@example.test',
  content_probability: .1, threshold: .5, evidence: [], recommended_action: 'Normal controls'});

module.exports = {mount, score, triage, tick, deferred};
