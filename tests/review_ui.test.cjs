'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '../lurescope/static/review.html'), 'utf8');
const scriptTag = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const scripts = [...html.matchAll(scriptTag)];
const markup = html.replace(scriptTag, '').replace(/<!--[\s\S]*?-->|<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
const fields = ['counts', 'within', 'extra'];
const example = ['2,2,0\n2,2,2\n0,0,0', '1', '2'];
const metrics = ['minimum', 'guaranteed', 'binding'];

// Run the two bundled scripts in document order, with only the IDs in the HTML.
function mount(t) {
  const nodes = new Map();
  const listeners = new Map();
  const writes = [];
  let focused;
  function listen(id) {
    return (type, fn) => {
      const key = id + ':' + type;
      if (!listeners.has(key)) listeners.set(key, []);
      listeners.get(key).push(fn);
    };
  }
  function element(tag, id, attrs = '', text = '') {
    return Object.seal({
      tag, attrs, children: [], scope: '', ariaInvalid: '', hidden: /\shidden(?:\s|=|$)/i.test(attrs),
      value: tag === 'textarea' ? text : attrs.match(/\svalue=["']([^"']*)["']/i)?.[1] ?? '',
      get textContent() { return text + this.children.map(child => child.textContent).join(''); },
      set textContent(value) {
        this.replaceChildren();
        text = String(value);
        writes.push({id, text}); // Include transient writes to hidden nodes and detached cells.
      },
      appendChild(child) { this.children.push(child); return child; },
      replaceChildren(...children) { text = ''; this.children = children; },
      addEventListener: listen(id),
      focus() { focused = id; },
    });
  }
  for (const [, tag, attrs, id, text] of markup.matchAll(/<(\w+)\b([^>]*\sid=["']([^"']+)["'][^>]*)>([^<]*)/gi)) {
    assert.ok(!nodes.has(id), 'duplicate ID: ' + id);
    nodes.set(id, element(tag, id, attrs, text.trim()));
  }
  function get(id) {
    assert.ok(nodes.has(id), 'unknown worksheet ID: ' + id);
    return nodes.get(id);
  }
  const requests = [];
  function offline() {
    requests.push('unexpected request');
    throw new Error('worksheet must be offline');
  }
  t.after(() => assert.deepEqual(requests, []));
  const context = vm.createContext({
    document: {getElementById: get, createElement: element},
    addEventListener: listen('window'), fetch: offline, XMLHttpRequest: offline,
    WebSocket: offline, EventSource: offline, Image: offline, navigator: {sendBeacon: offline},
  }, {codeGeneration: {strings: false, wasm: false}});
  context.window = context.self = context;
  assert.deepEqual(scripts.map(([, attrs]) => attrs.trim()), ['id="reviewCore"', 'id="reviewUI"']);
  for (const [, attrs, source] of scripts) {
    vm.runInContext(source, context, {filename: 'review.html ' + attrs.trim()});
  }
  function fire(id, type = 'click', init = {}) {
    const target = id === 'window' ? context : get(id);
    const handlers = listeners.get(id + ':' + type);
    assert.ok(handlers?.length, 'missing ' + type + ' listener on ' + id);
    for (const fn of handlers) fn.call(target, {type, target, currentTarget: target, ...init});
  }
  function edit(id, value, inputType = 'insertText') {
    get(id).value = value;
    fire(id, 'input', {inputType});
  }
  return {get, fire, edit, writes, focused: () => focused, text: id => get(id).textContent};
}

function noPlan(ui) {
  assert.equal(ui.get('success').hidden, true);
  for (const id of [...metrics, 'schedule']) assert.equal(ui.text(id), '', 'stale ' + id);
  assert.equal(ui.get('schedule').children.length, 0);
}

function revoked(ui) {
  noPlan(ui);
  assert.equal(ui.get('results').hidden, true);
  assert.equal(ui.get('shortage').hidden, true);
  assert.equal(ui.text('shortage'), '');
}

function plan(ui, totals, rows) {
  assert.equal(ui.text('error'), '');
  assert.equal(ui.get('results').hidden, false);
  assert.equal(ui.get('success').hidden, false);
  assert.equal(ui.get('shortage').hidden, true);
  assert.equal(ui.text('shortage'), '');
  assert.match(ui.text('status'), /\bfeasible\b/i);
  assert.deepEqual(metrics.map(ui.text), totals);
  assert.deepEqual(ui.get('schedule').children.map(row => {
    assert.equal(row.tag, 'tr');
    assert.deepEqual(row.children.map(cell => cell.tag), ['th', 'td', 'td', 'td', 'td']);
    assert.equal(row.children[0].scope, 'row');
    return row.children.map(cell => cell.textContent);
  }), rows);
}

function exampleShown(ui) {
  assert.deepEqual(fields.map(id => ui.get(id).value), example);
  assert.match(ui.text('status'), /example.*4 baseline.*2 extra/i);
  plan(ui, ['2', '2', 'Period 2'], [
    ['0', '2', '2', '0', '0'],
    ['1', '2', '2', '2', '2'],
    ['2', '0', '0', '0', '0'],
  ]);
}

test('prefilled example, keyboard-accessible controls, and repeat calculation without duplicate rows', t => {
  const ui = mount(t);
  exampleShown(ui);
  assert.equal(ui.get('counts').tag, 'textarea');
  assert.equal(ui.get('schedule').tag, 'tbody');
  assert.match(ui.get('status').attrs, /\srole="status"/);
  assert.match(ui.get('error').attrs, /\srole="alert"/);
  for (const id of ['within', 'extra']) {
    assert.equal(ui.get(id).tag, 'input');
    assert.match(ui.get(id).attrs, /\sinputmode="numeric"/);
  }
  for (const id of ['calculate', 'example', 'clear']) {
    assert.equal(ui.get(id).tag, 'button');
    assert.doesNotMatch(ui.get(id).attrs, /\s(?:disabled|hidden|tabindex="-1")/);
  }
  // Enter in the textarea inserts a newline. Keyboard activation of a native
  // button delivers click with detail 0, without requiring pointer events.
  ui.edit('counts', example[0] + '\n', 'insertLineBreak');
  revoked(ui);
  ui.fire('calculate', 'click', {detail: 0});
  assert.doesNotMatch(ui.text('status'), /example/i);
  assert.deepEqual(metrics.map(ui.text), ['2', '2', 'Period 2']);
  ui.fire('example', 'click', {detail: 0});
  exampleShown(ui);
});

test('pasted totals distinguish fixed bookings, actual coverage and the first tight deadline', t => {
  const ui = mount(t);
  ui.edit('counts', ' 001\t1\t5\r\n0\t0\t3\r\n0\t0\t2\r\n', 'insertFromPaste');
  ui.edit('within', '00');
  ui.edit('extra', '02');
  ui.fire('calculate');
  // With no delay, book for the same two extra cases in every possible period.
  plan(ui, ['6', '2', 'Period 0'], [
    ['0', '1', '1', '5', '2'],
    ['1', '0', '0', '3', '2'],
    ['2', '0', '0', '2', '2'],
  ]);
  assert.match(ui.text('status'), /1 baseline.*2 extra.*0–2.*Delay: 0.*Reserve 6/i);
  ui.edit('counts', '1,1001,5');
  ui.fire('calculate');
  plan(ui, ['0', '1,000', 'Period 0'], [['0', '1', '1,001', '5', '0']]);
});

function shortage(ui) {
  noPlan(ui);
  assert.equal(ui.get('results').hidden, false);
  assert.equal(ui.get('shortage').hidden, false);
  assert.equal(ui.text('error'), '');
  assert.match(ui.text('status'), /3 extra/i);
  assert.match(ui.text('shortage'), /shortfall:\s*1\b/i);
  // Both [0,2] and [1,2] are valid witnesses for the example with K = 3.
  const numbers = ui.text('shortage').match(/\d+/g).map(Number);
  assert.deepEqual(numbers, numbers[0] === 0 ? [0, 2, 7, 6, 1] : [1, 2, 5, 4, 1]);
}

function showState(ui, extra) {
  ui.fire('example');
  ui.edit('extra', extra);
  ui.fire('calculate');
  if (extra === '1') {
    assert.equal(ui.text('minimum'), '1');
    assert.equal(ui.get('schedule').children.length, 3);
  } else if (extra === '3') {
    shortage(ui);
  } else {
    assert.match(ui.text('error'), /\S/);
  }
}

test('a change without an input event also discards the previous answer', t => {
  const ui = mount(t);
  for (const id of fields) {
    ui.fire('example');
    ui.get(id).value = '';
    ui.fire(id, 'change');
    revoked(ui);
    assert.match(ui.text('status'), /changed/i);
  }
});

test('calculate replaces an old plan or shortage even without intervening input events', t => {
  const ui = mount(t);
  ui.get('extra').value = '3';
  ui.fire('calculate');
  shortage(ui);
  ui.get('extra').value = '0';
  ui.fire('calculate');
  plan(ui, ['0', '0', 'Period 2'], [
    ['0', '2', '2', '0', '0'],
    ['1', '2', '2', '2', '0'],
    ['2', '0', '0', '0', '0'],
  ]);
});

test('typing, deleting or pasting in any field immediately clears plans, shortages and errors', t => {
  const ui = mount(t);
  for (const edit of [
    ['counts', '7,7,7', 'insertFromPaste'],
    ['within', '', 'deleteContentBackward'],
    ['extra', '4', 'insertText'],
  ]) {
    for (const extra of ['1', '3', '+3']) {
      showState(ui, extra);
      ui.edit(...edit);
      revoked(ui);
      assert.equal(ui.text('error'), '');
      assert.match(ui.text('status'), /changed/i);
      assert.doesNotMatch(ui.text('status'), /\d|feasible|example|shortfall|capacity/i);
    }
  }
});

test('a failed calculation focuses and marks only the offending input until the next edit', t => {
  const ui = mount(t);
  for (const [index, id] of fields.entries()) {
    ui.edit(id, '+1');
    ui.get('calculate').focus();
    ui.fire('calculate');
    assert.match(ui.text('error'), /\S/);
    assert.equal(ui.focused(), id);
    assert.equal(ui.get(id).ariaInvalid, 'true');
    for (const other of fields) {
      if (other !== id) assert.notEqual(ui.get(other).ariaInvalid, 'true');
    }
    ui.edit(id, example[index]);
    assert.equal(ui.get(id).ariaInvalid, 'false');
    assert.equal(ui.text('error'), '');
  }
});

test('the live region announces Inputs changed only once per edit session', t => {
  const ui = mount(t);
  const announcements = () => ui.writes.filter(
    ({id, text}) => id === 'status' && /^Inputs changed\b/i.test(text)
  ).length;
  assert.equal(announcements(), 0);
  for (const session of [1, 2]) {
    ui.edit('extra', '', 'deleteContentBackward');
    assert.equal(announcements(), session);
    ui.edit('extra', String(session));
    ui.edit('within', '01');
    ui.edit('counts', example[0] + '\n', 'insertLineBreak');
    assert.match(ui.text('status'), /^Inputs changed\b/i);
    assert.equal(announcements(), session);
    ui.fire('calculate');
    assert.equal(ui.text('minimum'), String(session));
  }
});

test('invalid inputs revoke the previous answer without rendering raw values, even transiently', t => {
  const ui = mount(t);
  for (const id of fields) {
    for (const value of ['', '<private-marker>', '8765432109876543', ' 1', '1e0', '１２']) {
      ui.fire('example');
      if (value === '<private-marker>') ui.edit(id, value, 'insertFromPaste');
      else ui.get(id).value = value;
      ui.fire('calculate');
      revoked(ui);
      assert.match(ui.text('error'), /\S/);
      assert.equal(ui.text('status'), '');
    }
  }
  ui.fire('example');
  exampleShown(ui);
  for (const {text} of ui.writes) assert.doesNotMatch(text, /private-marker|8765|1e0|１２/);
});

for (const action of ['clear', 'pagehide']) {
  test(action + ' wipes all inputs, status, alert and hidden output in every result state', t => {
    const ui = mount(t);
    for (const extra of ['1', '3', '<private-marker>']) {
      showState(ui, extra);
      if (action === 'clear') {
        ui.fire('clear', 'click', {detail: 0});
        assert.equal(ui.focused(), 'counts');
      } else {
        ui.fire('window', 'pagehide', {persisted: true});
      }
      revoked(ui);
      for (const id of fields) assert.equal(ui.get(id).value, '', id);
      assert.equal(ui.text('status'), '');
      assert.equal(ui.text('error'), '');
    }
    ui.fire('example');
    exampleShown(ui);
  });
}
