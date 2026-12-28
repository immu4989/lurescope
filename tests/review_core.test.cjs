"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {inspect} = require("node:util");
const vm = require("node:vm");

const html = fs.readFileSync(path.join(__dirname, "../lurescope/static/review.html"), "utf8");
const core = html.match(/<script id="reviewCore">([\s\S]*?)<\/script>/);
assert.ok(core, "missing inline reviewCore");
const context = vm.createContext({});
vm.runInContext(core[1], context, {filename: "review.html#reviewCore"});
const {reviewReserve} = context;
assert.equal(typeof reviewReserve, "function");
const CoreError = vm.runInContext("Error", context);
const report = (...args) => structuredClone(reviewReserve(...args));
const example = "2,2,0\n2,2,2\n0,0,0";
const sum = values => values.reduce((a, b) => a + b, 0);

function checkShortage(result, rows, label = "worksheet example") {
  assert.equal(result.feasible, false, label);
  for (const key of ["reserved", "minimum_reserved", "guaranteed_extra", "first_binding_deadline"]) {
    assert.equal(result[key], null, key + ": " + label);
  }
  assert.ok(result.bottleneck, label);
  const {start, end} = result.bottleneck;
  assert.ok(Number.isInteger(start) && Number.isInteger(end), label);
  assert.ok(start >= 0 && start + result.within <= end && end < rows.length, label);
  const required = result.extra + sum(rows.slice(start, end + 1 - result.within).map(r => r[0]));
  const available = sum(rows.slice(start, end + 1).map(([, base, standby]) => base + standby));
  assert.ok(required > available, label);
  assert.deepEqual(result.bottleneck,
    {start, end, required, available, shortfall: required - available}, label);
}

test("the example shares two fixed slots; one more case is impossible", () => {
  const result = report(example, "1", "2");
  assert.equal(result.feasible, true);
  assert.equal(result.minimum_reserved, 2);
  assert.deepEqual(result.reserved, [0, 2, 0]);
  assert.equal(result.guaranteed_extra, 2);
  assert.equal(result.first_binding_deadline, 2);
  assert.equal(result.bottleneck, null);
  assert.deepEqual(report(example, "1", "1").reserved, [0, 1, 0]);
  const impossible = report(example, "1", "3");
  checkShortage(impossible, [[2, 2, 0], [2, 2, 2], [0, 0, 0]]);
  assert.equal(impossible.bottleneck.shortfall, 1);
});

test("comma and tab counts accept spaces, LF or CRLF, final newline and 16-digit tokens", () => {
  const expected = report(example, "1", "2");
  for (const delimiter of [",", "\t"]) {
    for (const newline of ["\n", "\r\n"]) {
      const padded = example.split("\n").map(line =>
        line.split(",").map(x => " " + x.padStart(16, "0") + " ").join(delimiter)
      ).join(newline);
      for (const ending of ["", newline]) {
        assert.deepEqual(report(padded + ending, "1".padStart(16, "0"), "2".padStart(16, "0")),
          expected);
      }
    }
  }
});

test("counts length is bounded before trimming or normalizing line endings", () => {
  const padded = "1,1,0".padEnd(32766, " ") + "\r\n";
  assert.deepEqual(report(padded, "0", "0"), report("1,1,0", "0", "0"));
  assert.throws(() => reviewReserve(" " + padded, "0", "0"), CoreError);
});

test("rejects blank, irregular or mixed records and non-ASCII whitespace", () => {
  for (const text of ["", " ", "\n", "\r\n", "\n1,0,0", "1,0,0\n\n", "1,0,0\n \n1,0,0",
    "1,0,0\r\n\r\n", "1,0,0\r", "1,0,0\r0,0,0", "1,0,0\r\r\n", "1,0,0\u20280,0,0",
    "arrived,base,standby\n1,1,0", "1,0", "1,0,0,0", "1,,0", "1\t\t0", "1 0 0", "1;0;0",
    "1,0\t0", "1\t0,0", "1,0,0\n0\t0\t0", "1\t0\t0\n0,0,0", "1 ,0,\u00a00", "\ufeff1,0,0",
    "1,0,0\v", "1,\f0,0", "1,0,0\0"]) {
    assert.throws(() => reviewReserve(text, "0", "0"), CoreError, JSON.stringify(text));
  }
});

test("only ASCII decimal strings, with no coercion or padding around controls", () => {
  const badDigits = ["", " ", "-1", "-0", "+1", "1.0", ".5", "1e0", "0x1", "0b1", "0 1",
    "1_0", "NaN", "Infinity", "１", "١", "1".padStart(17, "0")];
  for (const bad of badDigits) {
    for (let i = 0; i < 3; i++) {
      const cells = ["1", "1", "1"];
      cells[i] = bad;
      assert.throws(() => reviewReserve(cells.join(",") + "\n1,1,0", "0", "0"), CoreError);
    }
  }
  const nonStrings = [undefined, null, true, false, 0, 1, 1n, {}, ["1"], Object("1")];
  for (const bad of [...nonStrings, [example], Object(example)]) {
    assert.throws(() => reviewReserve(bad, "1", "2"), CoreError);
  }
  for (const bad of [...nonStrings, ...badDigits, " 1", "1 ", "\t1", "1\n", "1\r\n", "1\u00a0"]) {
    assert.throws(() => reviewReserve(example, bad, "2"), CoreError);
    assert.throws(() => reviewReserve(example, "1", bad), CoreError);
  }
});

test("rejects out-of-range counts, totals, horizons, deadlines and extra budgets", () => {
  for (const text of ["0,1,1", "1000000001,0,0", "1,1000000001,0", "1,0,1000000001",
    "1000000000,0,0\n1,0,0", "1,0,0" + "\n0,0,0".repeat(366)]) {
    assert.throws(() => reviewReserve(text, "0", "0"), CoreError);
  }
  assert.throws(() => reviewReserve("1,1,0", "1", "0"), CoreError);
  assert.throws(() => reviewReserve("1,1,0\n1,1,0", "1", "0"), CoreError);
  assert.throws(() => reviewReserve("1,0,0" + "\n0,0,0".repeat(365), "366", "0"), CoreError);
  assert.throws(() => reviewReserve(example, "1", "10000000000001"), CoreError);
});

test("errors never echo rejected cells, controls or neighboring synthetic counts", () => {
  const counts = "81726354,0,0";
  for (const args of [
    [counts + "\n0,PRIVATE_CANARY,0", "0", "0"],
    [counts + "\n0,9182736451,0", "0", "0"],
    [counts, "PRIVATE_CANARY", "0"], [counts, "0", "PRIVATE_CANARY"],
    [counts, "9182736451", "0"], [counts, "0", "91827364510000"],
  ]) {
    assert.throws(() => reviewReserve(...args), error => {
      assert.ok(error instanceof CoreError);
      assert.doesNotMatch(inspect(error, {showHidden: true}), /PRIVATE_CANARY|81726354|9182736451/);
      return true;
    });
  }
});

test("fixed staffing covers empty periods and charges even unused reservations", () => {
  const unit = 1_000_000_000;
  const result = report("1000000000,1000000000,1000000000" + "\n0,0,1000000000".repeat(365),
    "0", String(unit));
  assert.equal(result.periods, 366);
  assert.equal(result.arrived, unit);
  assert.deepEqual(result.reserved, Array(366).fill(unit));
  assert.equal(result.minimum_reserved, 366 * unit);
  assert.equal(result.guaranteed_extra, unit);
  assert.equal(result.first_binding_deadline, 0);
});

test("full-horizon capacities and maximum extra remain exact above 32 bits", () => {
  const counts = "1000000000,1000000000,1000000000" + "\n0,1000000000,1000000000".repeat(365);
  const result = report(counts, "365", "0");
  assert.equal(result.minimum_reserved, 0);
  assert.equal(result.guaranteed_extra, 365_000_000_000);
  assert.equal(result.first_binding_deadline, 365);
  const full = report(counts, "365", "731000000000");
  assert.equal(full.feasible, true);
  assert.deepEqual(full.reserved, Array(366).fill(1_000_000_000));
  assert.equal(full.minimum_reserved, 366_000_000_000);
  assert.equal(full.guaranteed_extra, 731_000_000_000);
  assert.equal(full.first_binding_deadline, 365);
  const impossible = report(counts, "365", "10000000000000");
  assert.equal(impossible.extra, 10_000_000_000_000);
  assert.equal(impossible.feasible, false);
  assert.deepEqual(impossible.bottleneck, {start: 0, end: 365, required: 10_001_000_000_000,
    available: 732_000_000_000, shortfall: 9_269_000_000_000});
});

function* vectors(limits, budget = Infinity, prefix = []) {
  if (prefix.length === limits.length) {
    yield prefix;
    return;
  }
  for (let n = 0; n <= Math.min(limits[prefix.length], budget); n++) {
    yield* vectors(limits, budget - n, [...prefix, n]);
  }
}

// Replay individual cases instead of using any of the worksheet's window inequalities.
function firstMiss(rows, within, reserved, burst) {
  const queue = [];
  for (const [t, [arrived, base]] of rows.entries()) {
    const count = arrived + (burst[t] ?? 0);
    for (let j = 0; j < count; j++) queue.push(t + within);
    queue.splice(0, base + reserved[t]);
    if (queue.length && queue[0] <= t) return t;
  }
  return Infinity;
}

function coverage(rows, within, reserved, bursts) {
  // First failure at k cases proves k-1 are guaranteed. A failure at zero
  // means even the baseline cannot be served with these fixed reservations.
  for (const [k, splits] of bursts.entries()) {
    let first = Infinity;
    for (const burst of splits) {
      first = Math.min(first, firstMiss(rows, within, reserved, burst));
    }
    if (first !== Infinity) return {guaranteed: k - 1, first};
  }
  assert.fail("burst range must exceed total spare capacity");
}

function checkScenario(rows, within, bursts) {
  const counts = rows.map(row => row.join(",")).join("\n");
  const arrived = sum(rows.map(row => row[0]));
  const bookings = [...vectors(rows.map(row => row[2]))].map(reserved => ({
    reserved, cost: sum(reserved), ...coverage(rows, within, reserved, bursts),
  }));
  for (const extra of [0, 1, 2]) {
    const label = JSON.stringify({rows, within, extra});
    const result = report(counts, String(within), String(extra));
    assert.equal(result.periods, rows.length, label);
    assert.equal(result.within, within, label);
    assert.equal(result.arrived, arrived, label);
    assert.equal(result.extra, extra, label);
    assert.ok(!("lower_bound" in result), label);
    const safe = bookings.filter(b => b.guaranteed >= extra);
    if (!safe.length) {
      checkShortage(result, rows, label);
      continue;
    }
    assert.equal(result.feasible, true, label);
    assert.equal(result.bottleneck, null, label);
    assert.ok(Array.isArray(result.reserved) && result.reserved.length === rows.length, label);
    const chosen = safe.find(b => b.reserved.every((z, t) => result.reserved[t] === z));
    assert.ok(chosen, label);
    assert.equal(chosen.cost, Math.min(...safe.map(b => b.cost)), label);
    assert.equal(result.minimum_reserved, chosen.cost, label);
    assert.equal(result.guaranteed_extra, chosen.guaranteed, label);
    assert.equal(result.first_binding_deadline, chosen.first, label);
  }
}

test("all binary horizons through four periods: optimal fixed bookings under every FIFO split", () => {
  for (let periods = 1; periods <= 4; periods++) {
    const binary = [...vectors(Array(periods).fill(1))];
    for (let within = 0; within < periods; within++) {
      const eligible = periods - within;
      // Even the fullest booking has at most two slots per period and a nonempty baseline.
      const limit = 2 * periods;
      const bursts = Array.from({length: limit + 1}, () => []);
      for (const burst of vectors(Array(eligible).fill(limit), limit)) bursts[sum(burst)].push(burst);
      for (const arrivals of vectors(Array(eligible).fill(1))) {
        if (!sum(arrivals)) continue;
        for (const base of binary) {
          for (const standby of binary) {
            const rows = base.map((b, t) => [arrivals[t] ?? 0, b, standby[t]]);
            checkScenario(rows, within, bursts);
          }
        }
      }
    }
  }
});
