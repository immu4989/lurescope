"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const html = fs.readFileSync(path.join(__dirname, "../lurescope/static/referrals.html"), "utf8");
const core = html.match(/<script id="referralCore">([\s\S]*?)<\/script>/);
assert.ok(core, "missing inline referralCore");
const context = vm.createContext({});
vm.runInContext(core[1], context, {filename: "referrals.html#referralCore"});
const {routingBounds} = context;
assert.equal(typeof routingBounds, "function");
// Construct plain inputs in the script's realm, without coercing invalid values.
const record = vm.runInContext("fields => ({...fields})", context);
const report = input => JSON.parse(JSON.stringify(routingBounds(Object.freeze(record(input)))));
const example = {population: 900, sample: 50, confirmed: 0, unresolved: 0,
  routed_fraud: 18, routed_benign: 72, routed_unresolved: 10, confidence_bps: 9500};

function choose(n, k) {
  if (k < 0 || k > n) return 0n;
  let ways = 1n;
  for (let i = 1; i <= k; i++) ways = ways * BigInt(n - i + 1) / BigInt(i);
  return ways;
}

// Directly count subsets for every candidate total, without a tail recurrence or search.
function upper(n, s, possible, bps) {
  const cutoff = choose(n, s) * BigInt(10000 - bps);
  let retained = 0;
  for (let k = 0; k <= n; k++) {
    let tail = 0n;
    for (let x = 0; x <= possible; x++) tail += choose(k, x) * choose(n - k, s - x);
    if (10000n * tail > cutoff) retained = k;
  }
  return retained;
}

function fraction(n, d) {
  let a = n, b = d;
  while (b) [a, b] = [b, a % b];
  return {numerator: n / a, denominator: d / a};
}

function oracle(input) {
  const {population, sample, confirmed, unresolved, confidence_bps,
    routed_fraud: fraud, routed_benign: benign, routed_unresolved: pending} = input;
  const possible = confirmed + unresolved;
  const upper_total = upper(population, sample, possible, confidence_bps);
  const referrals = fraud + benign + pending;
  // Enumerate whole tables so each pending referral contributes to exactly one class.
  const tables = [];
  for (let tp = fraud; tp <= fraud + pending; tp++) {
    for (let fn = confirmed; fn <= upper_total; fn++) {
      tables.push({tp, fp: referrals - tp, fn, tn: population - fn});
    }
  }
  function count(key) {
    const values = tables.map(row => row[key]);
    return {low: Math.min(...values), high: Math.max(...values)};
  }
  function rate(key, other) {
    const values = tables.filter(t => t[key] + t[other] > 0)
      .map(t => fraction(t[key], t[key] + t[other]))
      .sort((a, b) => a.numerator * b.denominator - b.numerator * a.denominator);
    return {low: values[0] ?? null, high: values.at(-1) ?? null,
      undefined_possible: values.length !== tables.length};
  }
  return {
    schema: "lurebench-routing-bounds-v1",
    bound: {schema: "lurebench-finite-audit-v1", population, sample, confirmed, unresolved,
      cleared: sample - possible, possible, confidence_bps, upper_total,
      upper_fraction: {numerator: upper_total, denominator: population}},
    processed: population + referrals, routed: {fraud, benign, unresolved: pending},
    counts: {tp: count("tp"), fp: count("fp"), fn: count("fn"), tn: count("tn")},
    rates: {recall: rate("tp", "fn"), false_positive_rate: rate("fp", "tn"),
      precision: rate("tp", "fp")},
  };
}

function* smallAudits() {
  for (let population = 1; population <= 5; population++) {
    for (let sample = 1; sample <= population; sample++) {
      for (let confirmed = 0; confirmed <= sample; confirmed++) {
        for (let unresolved = 0; unresolved <= sample - confirmed; unresolved++) {
          yield {population, sample, confirmed, unresolved};
        }
      }
    }
  }
}

test("small audits and label completions, including absent classes and no referrals", () => {
  const routes = [[0, 0, 0], [0, 2, 0], [2, 0, 0], [1, 2, 0], [0, 0, 2], [0, 1, 1], [1, 2, 3]];
  for (const audit of smallAudits()) {
    for (const confidence_bps of [1, 5000, 9500, 9999]) {
      for (const [routed_fraud, routed_benign, routed_unresolved] of routes) {
        const input = {...audit, confidence_bps, routed_fraud, routed_benign, routed_unresolved};
        assert.deepEqual(report(input), oracle(input), JSON.stringify(input));
      }
    }
  }
});

test("exact 1/20 and 10/20 tails are excluded until confidence rises one basis point", () => {
  for (const [unresolved, tie] of [[0, 9500], [1, 5000]]) {
    const totals = [tie - 1, tie, tie + 1].map(confidence_bps =>
      report({...example, population: 6, sample: 3, unresolved, confidence_bps}).bound.upper_total);
    assert.deepEqual(totals, [2, 2, 3]);
  }
});

test("worksheet example reduces rates but preserves the original audit denominator", () => {
  const {bound, rates} = report(example);
  assert.equal(bound.upper_total, 50);
  assert.deepEqual(bound.upper_fraction, {numerator: 50, denominator: 900});
  assert.deepEqual(rates, {
    recall: {low: fraction(9, 34), high: fraction(1, 1), undefined_possible: false},
    false_positive_rate: {low: fraction(2, 27), high: fraction(41, 466), undefined_possible: false},
    precision: {low: fraction(9, 50), high: fraction(7, 25), undefined_possible: false},
  });
});

test("independent limits conserve both queues at a large exact half-tail tie", () => {
  // With 500 frauds, complementing labels pairs every 499-draw below half with one above.
  const input = {...example, population: 1000, sample: 499, confirmed: 200, unresolved: 49,
    routed_unresolved: 910, confidence_bps: 5000};
  const {processed, bound, counts: {tp, fp, fn, tn}} = report(input);
  assert.equal(processed, 2000);
  assert.equal(bound.upper_total, 499);
  for (const [a, b] of [[tp, fp], [fn, tn]]) {
    assert.equal(a.low + b.high, 1000);
    assert.equal(a.high + b.low, 1000);
  }
});

test("requires exactly eight own numeric fields and rejects coercion", () => {
  const base = {...example, population: 1, sample: 1};
  for (const key of Object.keys(base)) {
    const missing = record(base);
    delete missing[key];
    assert.throws(() => routingBounds(missing), "missing " + key);
    for (const bad of ["1", true, false, null, undefined, [1], {}, Object(1), 1n, NaN, Infinity,
      -1, 0.5, Number.MAX_SAFE_INTEGER + 1]) {
      assert.throws(() => routingBounds(record({...base, [key]: bad})), key + ": " + String(bad));
    }
  }
  for (const bad of [null, undefined, 1, "1", [], Object.assign([], base), Object.create(base),
    Object.assign(new Date(0), base), record({...base, extra: 0}), record({...base, [Symbol()]: 0})]) {
    assert.throws(() => routingBounds(bad));
  }
});

test("rejects invalid sample, label partition, queue limits and confidence", () => {
  for (const patch of [{population: 0}, {population: 1001}, {sample: 0}, {sample: 901},
    {confirmed: 26, unresolved: 25}, {routed_unresolved: 911},
    {confidence_bps: 0}, {confidence_bps: 10000}]) {
    assert.throws(() => routingBounds(record({...example, ...patch})), JSON.stringify(patch));
  }
});
