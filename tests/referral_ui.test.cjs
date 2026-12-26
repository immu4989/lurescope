'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '../lurescope/static/referrals.html'), 'utf8');
const scriptTag = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const scripts = [...html.matchAll(scriptTag)];
const markup = html.replace(scriptTag, '').replace(/<!--[\s\S]*?-->|<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
const scenario = {
  population: '900', sample: '50', confirmed: '0', unresolved: '0',
  routed_fraud: '18', routed_benign: '72', routed_unresolved: '10', confidence_bps: '9500',
};
const fields = Object.keys(scenario);
const cells = ['recall', 'false_positive_rate', 'precision', 'missed', 'referred'];

// Only expose nodes actually present in the trusted worksheet, never IDs from JS.
function mount(t) {
  let focused;
  const nodes = new Map();
  const handlers = new Map();
  for (const [, tag, attrs, id, text] of markup.matchAll(/<(\w+)\b([^>]*\sid=["']([^"']+)["'][^>]*)>([^<]*)/gi)) {
    assert.ok(!nodes.has(id), 'duplicate ID: ' + id);
    const listeners = new Map();
    handlers.set(id, listeners);
    nodes.set(id, Object.seal({
      value: attrs.match(/\svalue=["']([^"']*)["']/i)?.[1] ?? '',
      hidden: /\shidden(?:\s|=|$)/i.test(attrs),
      textContent: text.trim(),
      focus() { focused = id; },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
    }));
    if (fields.includes(id)) {
      assert.equal(tag, 'input');
      assert.equal(attrs.match(/\stype=["']([^"']*)["']/i)?.[1] ?? 'text', 'text');
    }
    if (['calculate', 'example', 'clear'].includes(id)) assert.equal(tag, 'button');
    if (id === 'status') assert.match(attrs, /\s(?:aria-live=["'](?:polite|assertive)|role=["']status)["']/i);
  }
  function get(id) {
    assert.ok(nodes.has(id), 'unknown worksheet ID: ' + id);
    return nodes.get(id);
  }
  assert.equal(get('results').hidden, true);
  const requests = [];
  function request() {
    requests.push('network request');
    throw new Error('worksheet must be offline');
  }
  t.after(() => assert.deepEqual(requests, []));
  const context = vm.createContext({
    document: {getElementById: get}, fetch: request, XMLHttpRequest: request,
    WebSocket: request, EventSource: request, Image: request, navigator: {sendBeacon: request},
  }, {codeGeneration: {strings: false, wasm: false}});
  context.window = context.self = context;
  assert.deepEqual(scripts.map(([, attrs]) => attrs.trim()), ['id="referralCore"', 'id="referralUI"']);
  for (const [, attrs, source] of scripts) {
    vm.runInContext(source, context, {filename: 'referrals.html ' + attrs.trim()});
  }
  function fire(id, type = 'click') {
    const target = get(id);
    const listeners = handlers.get(id).get(type);
    assert.ok(listeners?.length, 'missing ' + type + ' listener on ' + id);
    for (const fn of listeners) fn.call(target, {type, target, currentTarget: target});
  }
  function calculate(values) {
    for (const id of fields) get(id).value = values[id];
    fire('calculate');
  }
  function revoked() {
    assert.equal(get('results').hidden, true);
    for (const id of cells) assert.equal(get(id).textContent, '', 'stale ' + id);
  }
  function shown() {
    assert.equal(get('error').textContent, '');
    assert.equal(get('results').hidden, false);
    assert.match(get('status').textContent, /\S/);
    for (const id of cells) assert.match(get(id).textContent, /\S/, id);
  }
  return {get, fire, calculate, revoked, shown, focused: () => focused};
}

test('example fills all eight fields and calculates immediately; clear removes inputs and results', t => {
  const ui = mount(t);
  ui.revoked();
  ui.fire('clear');
  const clearedStatus = ui.get('status').textContent;
  ui.fire('example');
  for (const id of fields) assert.match(ui.get(id).value, /^(?:0|[1-9][0-9]*)$/, id);
  ui.shown();
  assert.notEqual(ui.get('status').textContent, clearedStatus);
  const example = cells.map(id => ui.get(id).textContent);
  ui.fire('calculate');
  ui.shown();
  assert.deepEqual(cells.map(id => ui.get(id).textContent), example);
  assert.match(ui.get('status').textContent, /synthetic/i);
  assert.equal(ui.focused(), 'heading');
  ui.get('sample').value = '901';
  ui.fire('sample', 'input');
  ui.fire('calculate');
  assert.equal(ui.focused(), 'sample');
  ui.get('sample').value = '90';
  ui.fire('sample', 'input');
  ui.fire('calculate');
  assert.doesNotMatch(ui.get('status').textContent, /synthetic/i);
  ui.fire('clear');
  ui.revoked();
  for (const id of fields) assert.equal(ui.get(id).value, '', id);
  ui.fire('calculate');
  assert.match(ui.get('error').textContent, /\S/);
  ui.fire('clear');
  assert.equal(ui.get('error').textContent, '');
  ui.revoked();
});

test('calculate shows ordered reduced fractions and missed and falsely referred counts', t => {
  const ui = mount(t);
  ui.calculate(scenario);
  ui.shown();
  assert.match(ui.get('recall').textContent, /\b9\/34\b.*\b1\/1\b/s);
  assert.match(ui.get('false_positive_rate').textContent, /\b2\/27\b.*\b41\/466\b/s);
  assert.match(ui.get('precision').textContent, /\b9\/50\b.*\b7\/25\b/s);
  assert.match(ui.get('missed').textContent, /\b0\b\D+\b50\b/);
  assert.match(ui.get('referred').textContent, /\b72\b\D+\b82\b/);
  for (const id of ['recall', 'false_positive_rate', 'precision']) {
    assert.doesNotMatch(ui.get(id).textContent, /undefined/i);
  }
  // A full review leaves only the two unresolved cases uncertain.
  for (const [id, value] of Object.entries({sample: '900', confirmed: '1', unresolved: '2'})) {
    ui.get(id).value = value;
    ui.fire(id, 'input');
    ui.revoked();
  }
  ui.fire('calculate');
  ui.shown();
  assert.match(ui.get('missed').textContent, /\b1\b\D+\b3\b/);
  assert.match(ui.get('recall').textContent, /\b6\/7\b.*\b28\/29\b/s);
  assert.doesNotMatch(ui.get('recall').textContent, /9\/34/);
});

for (const type of ['input', 'change']) {
  test(type + ' on any field immediately hides and empties every result', t => {
    const ui = mount(t);
    for (const id of fields) {
      ui.calculate(scenario);
      ui.shown();
      ui.get(id).value = '1';
      ui.fire(id, type);
      ui.revoked();
    }
  });
}

test('calculate rejects noncanonical text and out-of-range counts even without an edit event', t => {
  const ui = mount(t);
  const invalid = [];
  for (const id of fields) invalid.push({[id]: ''}, {[id]: '0' + scenario[id]});
  for (const text of [' ', ' 1', '1 ', '\t1', '1\n', '+1', '-0', '-1', '1.0', '1e0',
    '0x1', '1_0', '1x', '１２', '١', 'NaN', 'Infinity', '9007199254740992']) {
    invalid.push({confirmed: text});
  }
  invalid.push({population: '0'}, {population: '1001'}, {sample: '0'}, {sample: '901'},
    {confirmed: '49', unresolved: '2'}, {routed_fraud: '919'},
    {confidence_bps: '0'}, {confidence_bps: '10000'});
  for (const bad of invalid) {
    ui.calculate(scenario);
    ui.shown();
    ui.calculate({...scenario, ...bad});
    assert.match(ui.get('error').textContent, /\S/, JSON.stringify(bad));
    ui.revoked();
  }
  ui.fire('example');
  ui.shown();
});

test('a pending referral can give both defined and undefined recall; no referrals can leave rates undefined', t => {
  const ui = mount(t);
  const small = {...scenario, population: '2', sample: '2', routed_fraud: '0',
    routed_benign: '1', routed_unresolved: '1'};
  ui.calculate(small);
  ui.shown();
  assert.match(ui.get('recall').textContent, /\b1\/1\b/);
  assert.match(ui.get('recall').textContent, /undefined/i);
  assert.match(ui.get('false_positive_rate').textContent, /\b1\/3\b.*\b1\/2\b/s);
  assert.match(ui.get('precision').textContent, /\b0\/1\b.*\b1\/2\b/s);

  ui.calculate({...small, confirmed: '2', routed_benign: '0', routed_unresolved: '0'});
  ui.shown();
  assert.match(ui.get('recall').textContent, /\b0\/1\b/);
  assert.doesNotMatch(ui.get('recall').textContent, /undefined/i);
  for (const id of ['false_positive_rate', 'precision']) {
    assert.match(ui.get(id).textContent, /undefined/i);
    assert.doesNotMatch(ui.get(id).textContent, /\d+\/\d+/);
  }
});
