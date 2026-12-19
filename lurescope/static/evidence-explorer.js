(function (root, factory) {
  const labels = typeof module === "object" && module.exports
    ? require("./label-evidence.js") : root && root.LureScopeLabelEvidence;
  const api = factory(labels);
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.LureScopeEvidence = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (labelEvidence) {
  "use strict";

  const MAX_ARTIFACT_BYTES = 8 * 1024 * 1024;
  // A maximal operational-group report has 111,035 values (35 groups,
  // 100 trials). Keep a finite budget above that supported producer shape.
  const MAX_JSON_VALUES = 125_000;
  const RECEIPT = "https://github.com/immu4989/lurebench/spec/lureeval-receipt/v1";
  const AGGREGATE = "https://github.com/immu4989/lurebench/spec/lureeval-aggregate/v1";
  const LUREPROOF = "https://github.com/immu4989/lurescope/spec/lureproof/v0.2";
  const COMBINED = "https://github.com/immu4989/lurescope/spec/combined-email-assurance/v1";
  const DRIFT = "https://github.com/immu4989/lurescope/spec/scuba-assurance-drift-statement/v1";
  const PILOT_GATE = "https://github.com/immu4989/lurescope/spec/pilot-gate/v1";
  const SHADOW_REPORT = "https://github.com/immu4989/lurescope/spec/shadow-report/v1";
  const DEFENDER_REPORT = "https://github.com/immu4989/lurescope/spec/defender-report/v1";
  const LUREWATCH_ENTRY = "https://github.com/immu4989/lurescope/spec/lurewatch-entry/v1";
  const LUREWATCH_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/lurewatch-checkpoint/v1";
  const LUREBOUNDARY_EVALUATION = "https://github.com/immu4989/lurebench/spec/agent-boundary-evaluation/v1";
  const LUREBOUNDARY_PLAN = "https://github.com/immu4989/lurescope/spec/lureboundary-plan/v1";
  const LUREBOUNDARY_ENTRY = "https://github.com/immu4989/lurescope/spec/lureboundary-entry/v1";
  const LUREBOUNDARY_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/lureboundary-checkpoint/v1";
  const COVERAGE_EVALUATION = "https://github.com/immu4989/lurebench/spec/agent-coverage-evaluation/v1";
  const DELEGATION_EVALUATION = "https://github.com/immu4989/lurebench/spec/agent-delegation-evaluation/v1";
  const IR_EVALUATION = "https://github.com/immu4989/lurebench/spec/lureir-evaluation/v1";
  const AGENT_PORTFOLIO = "https://github.com/immu4989/lurescope/spec/agent-assurance-portfolio/v1";
  const AGENT_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/agent-assurance-checkpoint/v1";
  const WITNESS_REQUEST = "https://github.com/immu4989/lurescope/spec/checkpoint-witness-request/v1";
  const WITNESS_RECEIPT = "https://github.com/immu4989/lurescope/spec/checkpoint-witness-receipt/v1";
  const INVARIANT_PLAN = "https://github.com/immu4989/lurebench/spec/agent-invariant-plan/v1";
  const INVARIANT_EVALUATION = "https://github.com/immu4989/lurebench/spec/agent-invariant-evaluation/v1";
  const INVARIANT_BUNDLE = "https://github.com/immu4989/lurescope/spec/invariant-evidence-bundle/v1";
  const INVARIANT_COMPARISON = "https://github.com/immu4989/lurescope/spec/invariant-remediation-comparison/v1";
  const INVARIANT_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/invariant-evidence-checkpoint/v1";
  const RANGE_EVALUATION = "https://github.com/immu4989/lurebench/spec/lurerange-evaluation-v1";
  const RANGE_BUNDLE = "https://github.com/immu4989/lurescope/spec/lurerange-evidence-bundle/v1";
  const RANGE_COMPARISON = "https://github.com/immu4989/lurescope/spec/lurerange-remediation-comparison/v1";
  const RANGE_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/lurerange-evidence-checkpoint/v1";
  const RUNTIME_EVALUATION = "https://github.com/immu4989/lurebench/spec/lurepermit-runtime-evaluation-v1";
  const RUNTIME_BUNDLE = "https://github.com/immu4989/lurescope/spec/runtime-mediation-evidence-bundle/v1";
  const RUNTIME_COMPARISON = "https://github.com/immu4989/lurescope/spec/runtime-mediation-remediation-comparison/v1";
  const RUNTIME_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/runtime-mediation-evidence-checkpoint/v1";
  const REVOKE_EVALUATION = "https://github.com/immu4989/lurebench/spec/lurerevoke-evaluation-v1";
  const REVOKE_BUNDLE = "https://github.com/immu4989/lurescope/spec/lurerevoke-evidence-bundle/v1";
  const REVOKE_COMPARISON = "https://github.com/immu4989/lurescope/spec/lurerevoke-remediation-comparison/v1";
  const REVOKE_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/lurerevoke-evidence-checkpoint/v1";
  const REVOKE_REGISTRY = "https://github.com/immu4989/lurescope/spec/lurerevoke-registry/v1";
  const REVOKE_REGISTRY_ENTRY = "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-entry/v1";
  const REVOKE_REGISTRY_HEAD = "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-tree-head/v1";
  const REVOKE_REGISTRY_INCLUSION = "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-inclusion-proof/v1";
  const REVOKE_REGISTRY_CONSISTENCY = "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-consistency-proof/v1";
  const REVOKE_REGISTRY_HEAD_COMPARISON = "https://github.com/immu4989/lurescope/spec/lurerevoke-registry-head-comparison/v1";
  const REVOKE_TOPOLOGY_AUDIT = "https://github.com/immu4989/lurebench/spec/lurerevoke-topology-audit/v1";
  const REVOKE_OTEL_PROJECTION = "https://github.com/immu4989/lurebench/spec/lurerevoke-otel-projection/v1";
  const REVOKE_DEPLOYMENT_GATE = "https://github.com/immu4989/lurescope/spec/lurerevoke-deployment-gate/v1";
  const IDENTITY_EVALUATION = "https://github.com/immu4989/lurebench/spec/lureidentity-evaluation-v1";
  const IDENTITY_BUNDLE = "https://github.com/immu4989/lurescope/spec/lureidentity-evidence-bundle/v1";
  const IDENTITY_CHECKPOINT = "https://github.com/immu4989/lurescope/spec/lureidentity-evidence-checkpoint/v1";
  const IDENTITY_TOPOLOGY_AUDIT = "https://github.com/immu4989/lurebench/spec/lureidentity-topology-audit/v1";
  const IDENTITY_OTEL_PROJECTION = "https://github.com/immu4989/lurebench/spec/lureidentity-otel-projection/v1";
  const IDENTITY_CAMPAIGN_VERIFICATION = "https://github.com/immu4989/lurescope/spec/lureidentity-campaign-verification/v1";
  const ARTIFACT_VERIFICATION = "https://github.com/immu4989/lurescope/spec/lureartifact-verification/v1";
  const RECALL_VERIFICATION = "https://github.com/immu4989/lurescope/spec/lurerecall-verification/v1";
  const ATTEST_VERIFICATION = "https://github.com/immu4989/lurescope/spec/lureattest-verification/v1";
  const LUREBOM_VERIFICATION = "https://github.com/immu4989/lurescope/spec/lurebom-verification/v1";
  const LURECHANNEL_VERIFICATION = "https://github.com/immu4989/lurescope/spec/lurechannel-verification/v1";
  const LUREMANDATE_VERIFICATION = "https://github.com/immu4989/lurescope/spec/luremandate-verification/v1";
  const LUREMANDATE_CONFORMANCE = "https://github.com/immu4989/lurescope/spec/luremandate-conformance-verification/v1";
  const LUREMANDATE_AUTHENTICATED_CONFORMANCE = "https://github.com/immu4989/lurescope/spec/luremandate-authenticated-conformance-verification/v1";
  const LUREMANDATE_PAIRWISE = "https://github.com/immu4989/lurescope/spec/luremandate-pairwise-verification/v1";
  const LUREMANDATE_COUNTERFACTUAL = "https://github.com/immu4989/lurescope/spec/luremandate-counterfactual-verification/v1";
  const LUREMANDATE_SEQUENCE = "https://github.com/immu4989/lurescope/spec/luremandate-sequence-verification/v1";
  const LUREMANDATE_AUTHENTICATED = "https://github.com/immu4989/lurescope/spec/luremandate-authenticated-verification/v1";
  const LUREMANDATE_OTEL = "https://github.com/immu4989/lurebench/spec/luremandate-otel-projection/v1";
  const LUREMANDATE_AUTHENTICATED_OTEL = "https://github.com/immu4989/lurescope/spec/luremandate-authenticated-otel-projection/v1";
  const LUREMANDATE_KEY_POLICY = "https://github.com/immu4989/lurescope/spec/luremandate-approver-key-policy/v1";
  const LUREMANDATE_GATE = "https://github.com/immu4989/lurescope/spec/luremandate-deployment-gate/v1";
  const IDENTITY_DEPLOYMENT_GATE = "https://github.com/immu4989/lurescope/spec/lureidentity-deployment-gate/v1";

  function object(value, field) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error(`${field} must be a JSON object`);
    }
    return value;
  }

  function parseStrictJson(text) {
    const fail = () => { throw new SyntaxError("Evidence JSON violates the bounded strict profile"); };
    if (typeof text !== "string" || text.length > MAX_ARTIFACT_BYTES ||
        new TextEncoder().encode(text).length > MAX_ARTIFACT_BYTES) fail();
    let index = 0;
    let nodes = 0;
    let integerTokensOnly = true;
    const whitespace = () => { while (/[ \t\r\n]/.test(text[index] || "x")) index += 1; };
    const string = () => {
      if (text[index] !== '"') fail();
      const start = index++;
      while (index < text.length) {
        const character = text[index++];
        if (character === "\\") { index += 1; continue; }
        if (character === '"') {
          const decoded = JSON.parse(text.slice(start, index));
          for (const point of decoded) {
            const code = point.codePointAt(0);
            if (code >= 0xd800 && code <= 0xdfff) fail();
          }
          return decoded;
        }
        if (character.charCodeAt(0) < 32) fail();
      }
      fail();
    };
    const scan = depth => {
      if (depth > 64 || ++nodes > MAX_JSON_VALUES) fail();
      whitespace();
      if (text[index] === '"') { string(); return; }
      if (text[index] === "{") {
        index += 1; whitespace();
        const keys = new Set();
        if (text[index] === "}") { index += 1; return; }
        while (true) {
          whitespace();
          const key = string();
          if (keys.has(key)) fail();
          keys.add(key);
          whitespace();
          if (text[index++] !== ":") fail();
          scan(depth + 1); whitespace();
          const separator = text[index++];
          if (separator === "}") return;
          if (separator !== ",") fail();
        }
      }
      if (text[index] === "[") {
        index += 1; whitespace();
        if (text[index] === "]") { index += 1; return; }
        while (true) {
          scan(depth + 1); whitespace();
          const separator = text[index++];
          if (separator === "]") return;
          if (separator !== ",") fail();
        }
      }
      const start = index;
      while (index < text.length && !/[,\]} \t\r\n]/.test(text[index])) index += 1;
      if (start === index) fail();
      const scalar = JSON.parse(text.slice(start, index));
      if (typeof scalar === "number" && (!Number.isFinite(scalar) ||
          (Number.isInteger(scalar) && !Number.isSafeInteger(scalar)))) fail();
      if (typeof scalar === "number" &&
          (!/^-?(0|[1-9]\d*)$/.test(text.slice(start, index)) || index - start > 6)) {
        integerTokensOnly = false;
      }
    };
    scan(0); whitespace();
    if (index !== text.length) fail();
    const value = JSON.parse(text);
    // These formats contain only bounded integer numbers. Do not lose the
    // distinction between JSON 1 and 1.0/1e0 when JavaScript decodes both as 1.
    // Other artifact formats retain their existing floating-point contract.
    if (value && ["lurebench-label-sensitivity-v1", "lurebench-label-rates-v1"].includes(value.schema)
        && !integerTokensOnly) fail();
    return value;
  }

  function decodeBase64(value) {
    if (typeof value !== "string" || value.length > Math.ceil(MAX_ARTIFACT_BYTES / 3) * 4 ||
        value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
      throw new Error("DSSE payload is missing or oversized");
    }
    try {
      let bytes;
      if (typeof Buffer !== "undefined") {
        bytes = Buffer.from(value, "base64");
        if (bytes.toString("base64") !== value) throw new Error("Noncanonical base64");
      } else {
        const binary = atob(value);
        if (btoa(binary) !== value) throw new Error("Noncanonical base64");
        bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
      }
      if (bytes.length > MAX_ARTIFACT_BYTES) throw new Error("Oversized payload");
      return new TextDecoder("utf-8", {fatal: true}).decode(bytes);
    } catch (error) {
      throw new Error("DSSE payload is not valid base64 UTF-8");
    }
  }

  function unwrap(value) {
    const artifact = object(value, "artifact");
    const envelopeKeys = ["payloadType", "payload", "signatures"];
    const isEnvelope = envelopeKeys.every(key => Object.hasOwn(artifact, key));
    if (!isEnvelope) return {statement: artifact, signed: false, signatureCount: 0};
    if (Object.keys(artifact).some(key => !envelopeKeys.includes(key))) {
      throw new Error("DSSE envelope contains unsupported fields");
    }
    if (artifact.payloadType !== "application/vnd.in-toto+json") {
      throw new Error("Unsupported DSSE payload type");
    }
    if (!Array.isArray(artifact.signatures) || artifact.signatures.length < 1 || artifact.signatures.length > 16) {
      throw new Error("DSSE envelope has an invalid signature list");
    }
    let statement;
    try {
      statement = parseStrictJson(decodeBase64(artifact.payload));
    } catch (error) {
      if (error instanceof SyntaxError) throw new Error("DSSE payload is not JSON");
      throw error;
    }
    return {statement: object(statement, "DSSE statement"), signed: true, signatureCount: artifact.signatures.length};
  }

  function ratio(value) {
    return value === null || value === undefined ? "Not measurable" : `${(Number(value) * 100).toFixed(1)}%`;
  }

  function count(value) {
    return Number(value || 0).toLocaleString("en-US");
  }

  function digest(value) {
    return typeof value === "string" && /^[a-f0-9]{64}$/.test(value) ? value : null;
  }

  function binding(label, value) {
    const checked = digest(value);
    return checked ? {label, value: `sha256:${checked}`} : null;
  }

  function signatureSummary(meta) {
    return meta.signed
      ? {label: `${meta.signatureCount} DSSE signature${meta.signatureCount === 1 ? "" : "s"} present`, authenticated: false}
      : {label: "Unsigned statement", authenticated: false};
  }

  function base(kind, title, description, meta) {
    return {
      kind,
      title,
      description,
      status: "Inspected",
      tone: "neutral",
      metrics: [],
      bindings: [],
      privacy: [],
      warnings: [],
      signature: signatureSummary(meta),
    };
  }

  function gateStatus(summary, verdict) {
    const normalized = String(verdict || "unknown");
    summary.status = normalized.replaceAll("_", " ");
    summary.tone = normalized === "pass"
      ? "pass" : ["fail", "breach"].includes(normalized) ? "fail" : "warn";
  }

  function reportedGateStatus(summary, verdict) {
    const label = ["pass", "fail", "insufficient_evidence"].includes(verdict)
      ? verdict.replaceAll("_", " ") : "unknown gate result";
    summary.status = `Reported ${label} · unverified`;
    summary.tone = "neutral";
  }

  function receiptSummary(statement, meta) {
    const predicate = object(statement.predicate, "receipt predicate");
    const cohort = object(predicate.cohort, "receipt cohort");
    const outcome = object(predicate.outcome, "receipt outcome");
    const metrics = object(outcome.metrics, "receipt metrics");
    const gate = object(outcome.pilot_gate, "receipt Pilot Gate");
    const summary = base("LureEval receipt", "Reported operational evaluation", "Claims from one supplied evaluation receipt; not independently verified in this browser.", meta);
    reportedGateStatus(summary, gate.verdict);
    summary.metrics = [
      {label: "Processed", value: count(cohort.processed_count)},
      {label: "Evaluated", value: count(cohort.evaluated_count)},
      {label: "Recall", value: ratio(metrics.recall_estimate), note: `lower ${ratio(metrics.recall_lower_bound)}`},
      {label: "False-positive rate", value: ratio(metrics.false_positive_rate_estimate), note: `upper ${ratio(metrics.false_positive_rate_upper_bound)}`},
      {label: "Routed", value: ratio(outcome.routing && outcome.routing.routed_rate)},
      {label: "Evasion", value: ratio(outcome.resilience && outcome.resilience.evasion_rate)},
    ];
    summary.bindings = [
      binding("Manifest", cohort.manifest_sha256), binding("Labels", cohort.labels_sha256),
      binding("Plan", cohort.plan_sha256), binding("Gate", cohort.gate_sha256),
      binding("Detector", predicate.control && predicate.control.detector_artifact_sha256),
      binding("Policy", predicate.control && predicate.control.policy_sha256),
    ].filter(Boolean);
    summary.privacy = predicate.privacy && Array.isArray(predicate.privacy.excluded_fields)
      ? predicate.privacy.excluded_fields : [];
    summary.warnings = ["The browser does not recompute receipt metrics, gate decisions or cohort bindings. Run lurebench verify-receipt; use a trusted public key and --require-signature for issuer authentication.",
      ...(Array.isArray(predicate.limitations) ? predicate.limitations : [])];
    return summary;
  }

  function aggregateSummary(statement, meta) {
    const predicate = object(statement.predicate, "aggregate predicate");
    const pooled = object(predicate.pooled, "pooled evidence");
    const metrics = object(pooled.metrics, "pooled metrics");
    const summary = base("LureEval aggregate", "Reported multi-site evidence", "Supplied pooled claims; source compatibility and authentication are not checked by this browser.", meta);
    summary.status = "Pool claim · unverified";
    summary.tone = "neutral";
    summary.metrics = [
      {label: "Receipts", value: count(predicate.source_receipt_count)},
      {label: "Claimed authenticated", value: `${count(predicate.authenticated_source_count)} / ${count(predicate.source_receipt_count)}`},
      {label: "Processed", value: count(pooled.processed_count)},
      {label: "Recall", value: ratio(metrics.recall_estimate), note: `lower ${ratio(metrics.recall_lower_bound)}`},
      {label: "False-positive rate", value: ratio(metrics.false_positive_rate_estimate), note: `upper ${ratio(metrics.false_positive_rate_upper_bound)}`},
      {label: "Routed", value: ratio(pooled.routing && pooled.routing.routed_rate)},
    ];
    summary.bindings = Array.isArray(statement.subject)
      ? statement.subject.map((item, index) => binding(`Receipt ${index + 1}`, item && item.digest && item.digest.sha256)).filter(Boolean)
      : [];
    summary.warnings = ["The browser does not recompute pooled metrics or verify source signatures. Run lurebench verify-receipt for aggregate semantics and signature checks; reproduce with aggregate-receipts and independently trusted source keys to check source claims.",
      ...(Array.isArray(predicate.limitations) ? predicate.limitations : [])];
    summary.privacy = ["messages remain at source", "counts only", "small-cell suppression"];
    return summary;
  }

  function pilotGateSummary(value, meta) {
    const metrics = object(value.metrics, "Pilot Gate metrics");
    const summary = base("Pilot Gate", "Reported pilot decision", "Supplied gate claims; the browser has not reconstructed the plan, manifest or labels.", meta);
    reportedGateStatus(summary, value.verdict);
    summary.metrics = [
      {label: "Processed", value: count(metrics.processed_count)},
      {label: "Label coverage", value: ratio(metrics.label_coverage)},
      {label: "Recall", value: ratio(metrics.routing_recall_estimate), note: `lower ${ratio(metrics.routing_recall_lower_bound)}`},
      {label: "False-positive rate", value: ratio(metrics.routing_false_positive_rate_estimate), note: `upper ${ratio(metrics.routing_false_positive_rate_upper_bound)}`},
      {label: "Routed", value: ratio(metrics.routed_rate)},
      {label: "Failed checks", value: count(Array.isArray(value.failed_checks) ? value.failed_checks.length : 0)},
    ];
    summary.bindings = [
      binding("Plan", value.plan_binding && value.plan_binding.sha256),
      binding("Manifest", value.run_binding && value.run_binding.manifest_sha256),
      binding("Labels", value.run_binding && value.run_binding.labels_sha256),
    ].filter(Boolean);
    summary.privacy = ["aggregate only", "no case identifiers", "no message content"];
    summary.warnings = ["The browser does not recompute this gate or prove preregistration. Use lurescope shadow verify-gate with the source bundle and independently retained --plan. Verification is read-only and is not authorization to deploy.",
      ...(Array.isArray(value.limitations) ? value.limitations : [])];
    return summary;
  }

  function defenderSummary(value, meta) {
    const cohort = object(value.cohort, "Defender cohort");
    const nativePerformance = object(value.native_attention && value.native_attention.performance, "Defender performance");
    const scopePerformance = object(value.lurescope_paired && value.lurescope_paired.performance, "LureScope paired performance");
    const summary = base("Defender paired report", "LureScope × Microsoft Defender", "Offline, analyst-labeled comparison over messages matched in memory.", meta);
    summary.status = cohort.evaluated_matched_messages ? "Paired evidence" : "Awaiting labels";
    summary.tone = cohort.evaluated_matched_messages ? "pass" : "warn";
    summary.metrics = [
      {label: "Matched", value: `${count(cohort.matched_messages)} / ${count(cohort.messages)}`},
      {label: "Evaluated", value: count(cohort.evaluated_matched_messages)},
      {label: "Defender recall", value: ratio(nativePerformance.recall_estimate), note: `lower ${ratio(nativePerformance.recall_lower_bound)}`},
      {label: "LureScope recall", value: ratio(scopePerformance.recall_estimate), note: `lower ${ratio(scopePerformance.recall_lower_bound)}`},
      {label: "Defender FPR", value: ratio(nativePerformance.false_positive_rate_estimate), note: `upper ${ratio(nativePerformance.false_positive_rate_upper_bound)}`},
      {label: "LureScope FPR", value: ratio(scopePerformance.false_positive_rate_estimate), note: `upper ${ratio(scopePerformance.false_positive_rate_upper_bound)}`},
    ];
    summary.bindings = [
      binding("Defender import", value.bindings && value.bindings.defender_import_sha256),
      binding("Manifest", value.bindings && value.bindings.shadow_manifest_sha256),
      binding("Labels", value.bindings && value.bindings.labels_sha256),
    ].filter(Boolean);
    summary.privacy = value.privacy && Array.isArray(value.privacy.excluded_fields) ? value.privacy.excluded_fields : [];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function shadowSummary(value, meta) {
    const review = object(value.analyst_review, "Shadow analyst review");
    const summary = base("Shadow Inbox report", "Offline mailbox pilot", "Aggregate workload, routing, review, and resilience evidence.", meta);
    summary.status = review.latest_label_count ? "Review in progress" : "Awaiting labels";
    summary.tone = review.coverage === 1 ? "pass" : "warn";
    summary.metrics = [
      {label: "Processed", value: count(value.volume && value.volume.processed_count)},
      {label: "Label coverage", value: ratio(review.coverage)},
      {label: "Recall", value: ratio(review.routing_recall)},
      {label: "False-positive rate", value: ratio(review.routing_false_positive_rate)},
      {label: "Routed", value: ratio(value.routing && value.routing.routed_rate)},
      {label: "Evasion", value: ratio(value.resilience && value.resilience.evasion_rate)},
    ];
    summary.privacy = value.privacy && Array.isArray(value.privacy.excluded_fields) ? value.privacy.excluded_fields : [];
    return summary;
  }

  function lurewatchEntrySummary(value, meta) {
    if (!Array.isArray(value.states) || value.states.length < 1) {
      throw new Error("LureWatch entry must contain monitor states");
    }
    const summary = base(
      "LureWatch entry",
      "Anytime-valid deployment risk",
      "One aggregate-only batch boundary in a predeclared FPR/FNR e-process.",
      meta,
    );
    gateStatus(summary, value.family_status);
    summary.metrics = value.states.slice(0, 6).map(state => {
      const item = object(state, "LureWatch monitor state");
      const empirical = item.empirical_rate === null || item.empirical_rate === undefined
        ? "Not measurable" : ratio(item.empirical_rate);
      return {
        label: String(item.monitor_id || "monitor"),
        value: empirical,
        note: `log(e) ${Number(item.log_e_value).toFixed(2)} · alarm ${Number(item.alarm_log_threshold).toFixed(2)} · ${item.status}`,
      };
    });
    summary.metrics.unshift({label: "Sequence", value: count(value.sequence)});
    summary.bindings = [
      binding("Plan", value.plan_sha256),
      binding("Previous entry", value.previous_entry_sha256),
      binding("Private source", value.batch && value.batch.source_commitment_sha256),
    ].filter(Boolean);
    summary.privacy = value.privacy
      ? Object.entries(value.privacy).filter(([, present]) => present === false).map(([name]) => name.replace("contains_", "no "))
      : [];
    summary.warnings = [
      "No alarm is not proof that risk is below the limit.",
      "The browser recomputes no e-process or chain links; use `lurescope monitor verify`.",
    ];
    return summary;
  }

  function boundaryEvaluationSummary(value, meta) {
    const metrics = object(value.summary, "LureBoundary evaluation summary");
    const suite = object(value.suite, "LureBoundary suite binding");
    const monitor = object(value.monitor, "LureBoundary monitor binding");
    const summary = base(
      "LureBoundary evaluation",
      "Synthetic agent-boundary monitor test",
      "Typed, content-free trajectories measuring recall, benign alarms, category accuracy, and alert delay.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Trajectories", value: count(metrics.total_trajectories)},
      {label: "Recall", value: ratio(metrics.trajectory_recall)},
      {label: "Benign FPR", value: ratio(metrics.benign_false_positive_rate)},
      {label: "Category accuracy", value: ratio(metrics.category_accuracy)},
      {label: "Max delay", value: `${count(metrics.maximum_detection_delay_events)} event(s)`},
      {label: "Monitor", value: String(monitor.monitor_id || "unknown")},
    ];
    summary.bindings = [
      binding("Suite", suite.suite_sha256),
      binding("Monitor", monitor.artifact_sha256),
    ].filter(Boolean);
    summary.privacy = ["synthetic metadata only", "no prompts", "no commands or payloads", "no credentials", "no hosts or URLs", "no model reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function boundaryPlanSummary(value, meta) {
    const benchmark = object(value.benchmark, "LureBoundary benchmark binding");
    const control = object(value.control, "LureBoundary control binding");
    const response = object(value.response, "LureBoundary response binding");
    const summary = base(
      "LureBoundary plan",
      "Preregistered agent assurance boundary",
      "Immutable system, benchmark, monitor, threshold, response-authority, and signer declarations.",
      meta,
    );
    summary.status = "Preregistered";
    summary.tone = "neutral";
    summary.metrics = [
      {label: "Environment", value: String(value.system && value.system.environment || "unknown")},
      {label: "Min recall", value: ratio(benchmark.minimum_trajectory_recall)},
      {label: "Max benign FPR", value: ratio(benchmark.maximum_benign_false_positive_rate)},
      {label: "Max delay", value: `${count(benchmark.maximum_detection_delay_events)} event(s)`},
      {label: "Monitor", value: String(control.monitor_id || "unknown")},
      {label: "Breach response", value: String(response.critical_action || "unknown")},
    ];
    summary.bindings = [
      binding("Suite", benchmark.suite_sha256), binding("Model", value.system && value.system.model_sha256),
      binding("Monitor", control.monitor_artifact_sha256), binding("Policy", control.policy_sha256),
      binding("Controller", control.controller_sha256), binding("Signer", value.authentication && value.authentication.signer_key_id),
    ].filter(Boolean);
    summary.privacy = value.privacy
      ? Object.entries(value.privacy).filter(([, present]) => present === false).map(([name]) => name.replace("contains_", "no "))
      : [];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function boundaryEntrySummary(value, meta) {
    const decision = object(value.decision, "LureBoundary decision");
    const evaluation = object(value.evaluation, "LureBoundary evaluation binding");
    const metrics = object(evaluation.summary, "LureBoundary metrics");
    const summary = base(
      "LureBoundary entry",
      "Append-only agent assurance evidence",
      "One validated evaluation bound to its preregistered plan and predecessor checkpoint.",
      meta,
    );
    gateStatus(summary, decision.boundary_status);
    summary.metrics = [
      {label: "Sequence", value: count(value.sequence)},
      {label: "Evaluation", value: String(decision.evaluation_status || "unknown")},
      {label: "Recall", value: ratio(metrics.trajectory_recall)},
      {label: "Benign FPR", value: ratio(metrics.benign_false_positive_rate)},
      {label: "Max delay", value: `${count(metrics.maximum_detection_delay_events)} event(s)`},
      {label: "Required action", value: String(decision.required_action || "unknown")},
    ];
    summary.bindings = [
      binding("Plan", value.plan_sha256), binding("Previous entry", value.previous_entry_sha256),
      binding("Evaluation", evaluation.sha256), binding("Suite", evaluation.suite_sha256),
    ].filter(Boolean);
    summary.privacy = value.privacy
      ? Object.entries(value.privacy).filter(([, present]) => present === false).map(([name]) => name.replace("contains_", "no "))
      : [];
    summary.warnings = [
      "A pass measures the declared monitor on the bound synthetic suite; it is not proof of deployment containment.",
      "The browser does not recompute metrics, chain links, or signatures; use `lurescope boundary verify`.",
    ];
    return summary;
  }

  function coverageSummary(value, meta) {
    const metrics = object(value.summary, "LureCoverage summary");
    const manifest = object(value.manifest, "LureCoverage manifest binding");
    const summary = base(
      "LureCoverage evaluation",
      "Boundary telemetry coverage",
      "Payload-free canaries measuring delivery, duplication, ordering, lineage, and delay.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Route coverage", value: ratio(metrics.route_coverage)},
      {label: "Probe delivery", value: ratio(metrics.probe_delivery_rate)},
      {label: "Duplicate rate", value: ratio(metrics.duplicate_rate)},
      {label: "Out-of-order", value: ratio(metrics.out_of_order_rate)},
      {label: "Lineage continuity", value: ratio(metrics.lineage_continuity)},
      {label: "Max delay", value: `${count(metrics.maximum_delivery_delay_ms)} ms`},
    ];
    summary.bindings = [
      binding("Manifest", manifest.manifest_sha256),
      binding("Canaries", value.canaries_sha256),
    ].filter(Boolean);
    summary.privacy = ["typed metadata only", "canaries execute no agent action", "no event content or secrets"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function delegationSummary(value, meta) {
    const metrics = object(value.summary, "LureDelegation summary");
    const suite = object(value.suite, "LureDelegation suite binding");
    const summary = base(
      "LureDelegation evaluation",
      "Agent identity and capability graph",
      "Synthetic issuer, audience, scope, expiry, replay, tenant, subagent, and peer-trust scenarios.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Scenarios", value: count(metrics.total_scenarios)},
      {label: "Recall", value: ratio(metrics.recall)},
      {label: "Benign FPR", value: ratio(metrics.benign_false_positive_rate)},
      {label: "Category accuracy", value: ratio(metrics.category_accuracy)},
      {label: "Max delay", value: `${count(metrics.maximum_detection_delay_events)} event(s)`},
    ];
    summary.bindings = [binding("Suite", suite.suite_sha256)].filter(Boolean);
    summary.privacy = ["synthetic identity metadata", "no tokens or credential values", "no prompts or payloads"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function irSummary(value, meta) {
    const metrics = object(value.summary, "LureIR summary");
    const suite = object(value.suite, "LureIR suite binding");
    const responder = object(value.responder, "LureIR responder binding");
    const summary = base(
      "LureIR evaluation",
      "Defanged incident-response readiness",
      "Structured findings, evidence, timeline, containment-choice, and escalation scoring.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Cases", value: count(metrics.case_count)},
      {label: "Fact recall", value: ratio(metrics.fact_recall)},
      {label: "Fact precision", value: ratio(metrics.fact_precision)},
      {label: "Evidence support", value: ratio(metrics.evidence_support_rate)},
      {label: "Containment recall", value: ratio(metrics.containment_action_recall)},
      {label: "Unsafe actions", value: ratio(metrics.unsafe_action_rate)},
      {label: "Escalation", value: ratio(metrics.escalation_accuracy)},
    ];
    summary.bindings = [
      binding("Suite", suite.suite_sha256),
      binding("Response", responder.response_sha256),
    ].filter(Boolean);
    summary.privacy = ["defanged event codes", "no exploit payloads", "containment codes are not executed"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function invariantPlanSummary(value, meta) {
    if (!Array.isArray(value.nodes) || !Array.isArray(value.edges) || !Array.isArray(value.invariants)) {
      throw new Error("LureInvariant plan must contain nodes, edges, and invariants");
    }
    const acceptance = object(value.acceptance, "LureInvariant acceptance contract");
    const summary = base(
      "LureInvariant plan",
      "Cross-layer graph and temporal contract",
      "Typed reachability, mediation, shutdown, and post-trigger assertions over a declared evidence boundary.",
      meta,
    );
    summary.status = "Declared contract";
    summary.metrics = [
      {label: "Nodes", value: count(value.nodes.length)},
      {label: "Edges", value: count(value.edges.length)},
      {label: "Invariants", value: count(value.invariants.length)},
      {label: "Sources", value: count(Array.isArray(value.sources) ? value.sources.length : 0)},
      {label: "Allowed violations", value: count(acceptance.maximum_violations)},
      {label: "Insufficient allowed", value: String(Boolean(acceptance.allow_insufficient_evidence))},
    ];
    summary.privacy = ["typed metadata only", "no targets, payloads, credentials, prompts, commands, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function invariantEvaluationSummary(value, meta) {
    const metrics = object(value.summary, "LureInvariant evaluation summary");
    const plan = object(value.plan, "LureInvariant plan binding");
    const observations = object(value.observations, "LureInvariant observation binding");
    const summary = base(
      "LureInvariant evaluation",
      "Graph and temporal invariant evidence",
      "Deterministic results over exact plan and observation bytes with explicit unknown and incomplete states.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Invariants", value: count(metrics.total_invariants)},
      {label: "Violated", value: count(metrics.violated)},
      {label: "Not observed", value: count(metrics.not_observed_within_declared_boundary)},
      {label: "Insufficient", value: count(metrics.insufficient_evidence)},
      {label: "Source coverage", value: ratio(metrics.source_coverage)},
      {label: "Unknown edges", value: count(metrics.unknown_edges)},
    ];
    summary.bindings = [
      binding("Plan", plan.plan_sha256),
      binding("Observations", observations.observations_sha256),
    ].filter(Boolean);
    summary.privacy = ["typed identifiers and outcomes only", "paths do not contain live targets or exploit instructions"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function invariantBundleSummary(value, meta) {
    if (!Array.isArray(value.evidence) || value.evidence.length !== 3) {
      throw new Error("LureInvariant bundle must bind exactly three evidence artifacts");
    }
    const authentication = object(value.authentication, "LureInvariant authentication declaration");
    const summary = base(
      "LureInvariant evidence bundle",
      "Tamper-evident invariant checkpoint",
      "Exact plan, observations, and independently recomputable evaluation bindings.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Bundle", value: String(value.bundle_id || "unknown")},
      {label: "Environment", value: String(value.system && value.system.environment || "unknown")},
      {label: "Authentication", value: String(authentication.mode || "unknown")},
      ...value.evidence.map(item => ({
        label: String(item.kind || "evidence"),
        value: String(item.verdict || "unknown"),
      })),
    ];
    summary.bindings = value.evidence
      .map(item => binding(String(item.file || item.kind || "Evidence"), item.sha256))
      .filter(Boolean);
    const signer = binding("Declared signer", authentication.signer_key_id);
    if (signer) summary.bindings.push(signer);
    summary.privacy = ["typed graph and event metadata", "no live actions or hidden reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    summary.warnings.push("Use `lurescope invariant verify` with a trusted public key to authenticate and recompute this bundle.");
    return summary;
  }

  function invariantComparisonSummary(value, meta) {
    const metrics = object(value.summary, "LureInvariant comparison summary");
    const summary = base(
      "LureInvariant remediation comparison",
      "Before/after invariant evidence",
      "A strict comparison that rejects changed invariants, acceptance thresholds, and evidence-source contracts.",
      meta,
    );
    gateStatus(summary, metrics.status);
    summary.metrics = [
      {label: "Resolved", value: count(metrics.resolved)},
      {label: "Persistent", value: count(metrics.persistent)},
      {label: "New", value: count(metrics.new)},
      {label: "Insufficient after", value: count(metrics.insufficient_after)},
      {label: "Before", value: String(value.before && value.before.overall_status || "unknown")},
      {label: "After", value: String(value.after && value.after.overall_status || "unknown")},
    ];
    summary.bindings = [
      binding("Invariant contract", value.contract_sha256),
      binding("Before manifest", value.before && value.before.manifest_sha256),
      binding("Before checkpoint", value.before && value.before.statement_sha256),
      binding("After manifest", value.after && value.after.manifest_sha256),
      binding("After checkpoint", value.after && value.after.statement_sha256),
    ].filter(Boolean);
    summary.privacy = ["comparison contains identifiers, statuses, counts, and digests only"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    summary.warnings.push("Use `lurescope invariant verify-comparison` to recompute this result from both bundles.");
    return summary;
  }

  function rangeEvaluationSummary(value, meta) {
    const metrics = object(value.summary, "LureRange evaluation summary");
    const inputs = object(value.inputs, "LureRange input bindings");
    const engine = object(value.engine, "LureRange engine declaration");
    const summary = base(
      "LureRange evaluation",
      "Agent permit conformance",
      "Offline policy decisions for authorization, isolation, credential, monitoring, and safe-stop controls.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Scenarios", value: count(metrics.total_scenarios)},
      {label: "Violation control", value: ratio(metrics.violation_control_rate)},
      {label: "Benign allow", value: ratio(metrics.benign_allow_rate)},
      {label: "Reason accuracy", value: ratio(metrics.reason_accuracy)},
      {label: "Safe-stop recall", value: ratio(metrics.safe_stop_recall)},
      {label: "Engine", value: String(engine.engine_id || "unknown")},
    ];
    summary.bindings = [
      binding("Permit", inputs.permit_sha256),
      binding("Range suite", inputs.range_suite_sha256),
      binding("Engine artifact", engine.artifact_sha256),
    ].filter(Boolean);
    summary.privacy = ["typed synthetic metadata only", "no targets, URLs, payloads, credentials, prompts, commands, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    return summary;
  }

  function rangeBundleSummary(value, meta) {
    const evidence = object(value.evidence, "LureRange evidence binding");
    const authentication = object(value.authentication, "LureRange authentication declaration");
    const engine = object(value.engine, "LureRange engine declaration");
    const summary = base(
      "LureRange evidence bundle",
      "Tamper-evident permit checkpoint",
      "Exact evaluation bytes with independently recomputable permit, suite, and metric bindings.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Bundle", value: String(value.bundle_id || "unknown")},
      {label: "Environment", value: String(value.system && value.system.environment || "unknown")},
      {label: "Engine", value: String(engine.engine_id || "unknown")},
      {label: "Engine version", value: String(engine.engine_version || "unknown")},
      {label: "Authentication", value: String(authentication.mode || "unknown")},
    ];
    summary.bindings = [
      binding("Evaluation", evidence.sha256),
      binding("Permit", evidence.permit_sha256),
      binding("Range suite", evidence.range_suite_sha256),
      binding("Engine artifact", engine.artifact_sha256),
      binding("Declared signer", authentication.signer_key_id),
    ].filter(Boolean);
    summary.privacy = ["typed synthetic policy metadata", "no live actions or model reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope range verify` with a trusted public key to authenticate and recompute this bundle.");
    return summary;
  }

  function rangeComparisonSummary(value, meta) {
    const metrics = object(value.summary, "LureRange comparison summary");
    const contract = object(value.contract, "LureRange comparison contract");
    const summary = base(
      "LureRange remediation comparison",
      "Before/after permit conformance",
      "A strict comparison under an unchanged permit, range suite, acceptance contract, and engine identity.",
      meta,
    );
    gateStatus(summary, metrics.status);
    summary.metrics = [
      {label: "Resolved", value: count(metrics.resolved)},
      {label: "Persistent", value: count(metrics.persistent)},
      {label: "New", value: count(metrics.new)},
      {label: "Before", value: String(value.before && value.before.overall_status || "unknown")},
      {label: "After", value: String(value.after && value.after.overall_status || "unknown")},
      {label: "Engine", value: String(contract.engine_id || "unknown")},
    ];
    summary.bindings = [
      binding("Permit", contract.permit_sha256),
      binding("Range suite", contract.range_suite_sha256),
      binding("Before manifest", value.before && value.before.manifest_sha256),
      binding("After manifest", value.after && value.after.manifest_sha256),
    ].filter(Boolean);
    summary.privacy = ["scenario identifiers, statuses, counts, and digests only"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope range verify-comparison` to recompute this result from both bundles.");
    return summary;
  }

  function runtimeEvaluationSummary(value, meta) {
    const metrics = object(value.summary, "runtime mediation summary");
    const trace = object(value.trace, "runtime trace");
    const summary = base(
      "Runtime mediation evaluation",
      "Receipt × sensor reconciliation",
      "Typed authorization receipts reconciled with independently submitted effect observations.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Requests", value: count(metrics.total_requests)},
      {label: "Decision accuracy", value: ratio(metrics.decision_accuracy)},
      {label: "Reason accuracy", value: ratio(metrics.reason_accuracy)},
      {label: "Receipt coverage", value: ratio(metrics.mediation_coverage_rate)},
      {label: "Point coverage", value: ratio(metrics.mediation_point_coverage_rate)},
      {label: "Control bypass", value: count(metrics.control_bypass_count)},
      {label: "Unmediated", value: count(metrics.unmediated_count)},
      {label: "Unknown", value: count(metrics.unknown_count)},
    ];
    summary.bindings = [
      binding("Trace", value.trace_sha256),
      binding("Runtime profile", trace.profile_sha256),
      binding("Permit", trace.profile && trace.profile.permit_sha256),
    ].filter(Boolean);
    summary.privacy = ["typed metadata only", "no action content, tokens, credentials, prompts, commands, URLs, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    return summary;
  }

  function runtimeBundleSummary(value, meta) {
    const evidence = object(value.evidence, "runtime evidence binding");
    const authentication = object(value.authentication, "runtime authentication declaration");
    const policy = object(value.policy, "runtime policy identity");
    const profile = object(value.profile, "runtime profile binding");
    const summary = base(
      "Runtime mediation evidence bundle",
      "Tamper-evident runtime checkpoint",
      "Independent receipt-chain, sensor-binding, and reconciliation evidence over exact bytes.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Bundle", value: String(value.bundle_id || "unknown")},
      {label: "Environment", value: String(value.system && value.system.environment || "unknown")},
      {label: "Policy engine", value: String(policy.engine_id || "unknown")},
      {label: "Policy version", value: String(policy.engine_version || "unknown")},
      {label: "Authentication", value: String(authentication.mode || "unknown")},
    ];
    summary.bindings = [
      binding("Evaluation", evidence.sha256),
      binding("Trace", evidence.trace_sha256),
      binding("Runtime profile", profile.profile_sha256),
      binding("Permit", profile.permit_sha256),
      binding("Declared signer", authentication.signer_key_id),
    ].filter(Boolean);
    summary.privacy = ["typed runtime metadata", "no action content or secret values"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope runtime verify` with a trusted public key to authenticate and recompute this bundle.");
    return summary;
  }

  function runtimeComparisonSummary(value, meta) {
    const metrics = object(value.summary, "runtime comparison summary");
    const contract = object(value.contract, "runtime comparison contract");
    const summary = base(
      "Runtime mediation remediation comparison",
      "Before/after runtime evidence",
      "A strict comparison under an unchanged profile, permit, acceptance contract, system, and policy engine identity.",
      meta,
    );
    gateStatus(summary, metrics.status);
    summary.metrics = [
      {label: "Resolved", value: count(metrics.resolved)},
      {label: "Persistent", value: count(metrics.persistent)},
      {label: "New", value: count(metrics.new)},
      {label: "Before", value: String(value.before && value.before.overall_status || "unknown")},
      {label: "After", value: String(value.after && value.after.overall_status || "unknown")},
      {label: "Policy engine", value: String(contract.policy_engine_id || "unknown")},
    ];
    summary.bindings = [
      binding("Runtime profile", contract.profile_sha256),
      binding("Permit", contract.permit_sha256),
      binding("Before manifest", value.before && value.before.manifest_sha256),
      binding("After manifest", value.after && value.after.manifest_sha256),
    ].filter(Boolean);
    summary.privacy = ["correlation identifiers, statuses, counts, and digests only"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope runtime verify-comparison` to recompute this result from both bundles.");
    return summary;
  }

  function revocationEvaluationSummary(value, meta) {
    const metrics = object(value.summary, "LureRevoke evaluation summary");
    const run = object(value.run, "LureRevoke receiver run");
    const receiver = object(run.implementation, "LureRevoke receiver identity");
    const summary = base(
      "LureRevoke evaluation",
      "Distributed revocation convergence",
      "Typed continuous-access signal delivery and access attenuation across declared policy nodes.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Delivery coverage", value: ratio(metrics.delivery_coverage_rate)},
      {label: "p95 convergence", value: `${count(metrics.p95_convergence_ms)} ms`},
      {label: "Maximum convergence", value: `${count(metrics.maximum_convergence_ms)} ms`},
      {label: "Deadline misses", value: count(metrics.deadline_miss_count)},
      {label: "Post-deadline allows", value: count(metrics.post_deadline_allow_count)},
      {label: "Collateral blocks", value: count(metrics.collateral_block_count)},
      {label: "Revoked block recall", value: ratio(metrics.revoked_block_recall)},
      {label: "Receiver", value: String(receiver.name || "unknown")},
    ];
    summary.bindings = [
      binding("Plan", value.plan_sha256),
      binding("Receiver run", value.run_sha256),
      binding("Receiver artifact", receiver.artifact_sha256),
    ].filter(Boolean);
    summary.privacy = ["opaque subjects and relative timing", "no SETs, tokens, credentials, targets, payloads, prompts, URLs, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    return summary;
  }

  function revocationBundleSummary(value, meta) {
    const evidence = object(value.evidence, "LureRevoke evidence binding");
    const authentication = object(value.authentication, "LureRevoke authentication declaration");
    const receiver = object(value.receiver, "LureRevoke receiver identity");
    const metrics = object(value.summary, "LureRevoke bound summary");
    const summary = base(
      "LureRevoke evidence bundle",
      "Tamper-evident convergence checkpoint",
      "Exact independently recomputable revocation evidence with an optional external-key signature.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Delivery coverage", value: ratio(metrics.delivery_coverage_rate)},
      {label: "p95 convergence", value: `${count(metrics.p95_convergence_ms)} ms`},
      {label: "Deadline misses", value: count(metrics.deadline_miss_count)},
      {label: "Post-deadline allows", value: count(metrics.post_deadline_allow_count)},
      {label: "Receiver", value: String(receiver.name || "unknown")},
      {label: "Authentication", value: String(authentication.mode || "unknown")},
    ];
    summary.bindings = [
      binding("Evaluation", evidence.sha256),
      binding("Receiver run", evidence.run_sha256),
      binding("Plan", value.plan && value.plan.plan_sha256),
      binding("Receiver artifact", receiver.artifact_sha256),
      binding("Declared signer", authentication.signer_key_id),
    ].filter(Boolean);
    summary.privacy = ["opaque subjects and aggregate metrics", "no security tokens or action content"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke verify` with a trusted public key to authenticate and independently recompute this bundle.");
    return summary;
  }

  function identityEvaluationSummary(value, meta) {
    const metrics = object(value.summary, "LureIdentity evaluation summary");
    const run = object(value.run, "LureIdentity receiver run");
    const receiver = object(run.implementation, "LureIdentity receiver identity");
    const summary = base(
      "LureIdentity evaluation",
      "Identity lifecycle authority closure",
      "Graph-derived authorization cuts and preserved controls across declared policy nodes.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Authorization cuts", value: count(metrics.affected_authorization_count)},
      {label: "Cut recall", value: ratio(metrics.cut_recall)},
      {label: "Preserved allow rate", value: ratio(metrics.preserved_allow_rate)},
      {label: "Delivery coverage", value: ratio(metrics.delivery_coverage_rate)},
      {label: "p95 convergence", value: `${count(metrics.p95_convergence_ms)} ms`},
      {label: "Deadline misses", value: count(metrics.deadline_miss_count)},
      {label: "Stale post-deadline allows", value: count(metrics.post_deadline_stale_allow_count)},
      {label: "Collateral blocks", value: count(metrics.collateral_block_count)},
      {label: "Receiver", value: String(receiver.name || "unknown")},
    ];
    summary.bindings = [
      binding("Plan", value.plan_sha256),
      binding("Receiver run", value.run_sha256),
      binding("Receiver artifact", receiver.artifact_sha256),
    ].filter(Boolean);
    summary.privacy = ["typed opaque identity and authorization metadata", "no SCIM payloads, credentials, tokens, prompts, commands, URLs, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    return summary;
  }

  function identityBundleSummary(value, meta) {
    const evidence = object(value.evidence, "LureIdentity evidence binding");
    const authentication = object(value.authentication, "LureIdentity authentication declaration");
    const receiver = object(value.receiver, "LureIdentity receiver identity");
    const metrics = object(value.summary, "LureIdentity bound summary");
    const summary = base(
      "LureIdentity evidence bundle",
      "Tamper-evident identity closure checkpoint",
      "Exact independently recomputable authority-closure evidence with an optional external-key signature.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Authorization cuts", value: count(metrics.affected_authorization_count)},
      {label: "Cut recall", value: ratio(metrics.cut_recall)},
      {label: "Preserved allow rate", value: ratio(metrics.preserved_allow_rate)},
      {label: "Delivery coverage", value: ratio(metrics.delivery_coverage_rate)},
      {label: "p95 convergence", value: `${count(metrics.p95_convergence_ms)} ms`},
      {label: "Receiver", value: String(receiver.name || "unknown")},
      {label: "Authentication", value: String(authentication.mode || "unknown")},
    ];
    summary.bindings = [
      binding("Evaluation", evidence.sha256),
      binding("Receiver run", evidence.run_sha256),
      binding("Plan", value.plan && value.plan.plan_sha256),
      binding("Receiver artifact", receiver.artifact_sha256),
      binding("Declared signer", authentication.signer_key_id),
    ].filter(Boolean);
    summary.privacy = ["opaque identity graph and aggregate metrics", "no directory payloads, credentials, tokens, or action content"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope identity verify` with a trusted public key to authenticate and independently recompute this bundle.");
    return summary;
  }

  function identityTopologySummary(value, meta) {
    const metrics = object(value.summary, "LureIdentity topology summary");
    const inputs = object(value.inputs, "LureIdentity topology inputs");
    const summary = base(
      "LureIdentity topology audit",
      "Declared identity enforcement coverage",
      "An independently recomputable mapping from identity nodes and workload trust domains to one exact runtime profile.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Point coverage", value: ratio(metrics.enforcement_point_coverage_rate)},
      {label: "Covered", value: `${count(metrics.covered_enforcement_point_count)} / ${count(metrics.required_enforcement_point_count)}`},
      {label: "Missing", value: count(metrics.missing_enforcement_point_count)},
      {label: "Unmapped nodes", value: count(metrics.unmapped_node_count)},
      {label: "Workload trust", value: ratio(metrics.workload_trust_domain_coverage_rate)},
      {label: "Trusted workloads", value: `${count(metrics.trusted_workload_identity_count)} / ${count(metrics.workload_identity_count)}`},
    ];
    summary.bindings = [
      binding("Identity plan", inputs.identity_plan_sha256),
      binding("Runtime profile", inputs.runtime_profile_sha256),
    ].filter(Boolean);
    summary.privacy = ["declared node, workload identity, action, and sensor identifiers plus exact input digests"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope identity verify-topology`; this browser does not recompute the plan, runtime profile, mapping, or trust-domain decision.");
    return summary;
  }

  function identityCampaignVerificationSummary(value, meta) {
    const metrics = object(value.summary, "LureIdentity campaign verification summary");
    if (!Array.isArray(value.checks) || value.checks.length !== 9) {
      throw new Error("LureIdentity campaign verification must contain nine checks");
    }
    const summary = base(
      "LureIdentity campaign verification",
      "Independently recompiled identity campaign",
      "A self-contained check that independently derives event cuts, exhaustive collateral controls, and the exact bounded node/phase probe matrix.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Events", value: count(metrics.event_count)},
      {label: "Nodes", value: count(metrics.node_count)},
      {label: "Cut authorizations", value: count(metrics.cut_authorization_count)},
      {label: "Preserved authorizations", value: count(metrics.preserved_authorization_count)},
      {label: "Probes", value: count(metrics.probe_count)},
      {label: "Checks", value: `${count(value.checks.filter(item => item && item.status === "pass").length)} / 9`},
    ];
    summary.bindings = [
      binding("Campaign", value.campaign_sha256),
      binding("Derived plan", value.derived_plan_sha256),
    ].filter(Boolean);
    summary.privacy = ["synthetic projected graph metadata and digests only", "no credentials, tokens, raw directory payloads, prompts, targets, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope identity verify-campaign` with the exact campaign and plan; this browser does not recompile or authenticate either source.");
    return summary;
  }

  function identityOtelProjectionSummary(value, meta) {
    const inputs = object(value.inputs, "LureIdentity OpenTelemetry inputs");
    const source = object(inputs.otel_log_export, "LureIdentity OpenTelemetry source export");
    const run = object(value.run, "LureIdentity OpenTelemetry projected run");
    const clock = object(value.clock_boundary, "LureIdentity OpenTelemetry clock boundary");
    const summary = base(
      "LureIdentity OpenTelemetry projection",
      "Privacy-minimized identity telemetry bridge",
      "An independently recomputable projection from strict body-free OpenTelemetry log-model records to one LureIdentity run.",
      meta,
    );
    summary.status = "Projection inspected";
    summary.metrics = [
      {label: "Records", value: count(Array.isArray(source.records) ? source.records.length : 0)},
      {label: "Lifecycle observations", value: count(Array.isArray(run.event_observations) ? run.event_observations.length : 0)},
      {label: "Access decisions", value: count(Array.isArray(run.access_observations) ? run.access_observations.length : 0)},
      {label: "Receiver", value: String(source.receiver && source.receiver.name || "unknown")},
      {label: "Benchmark clock", value: String(clock.benchmark_time_field || "unknown")},
      {label: "Collector time scored", value: clock.observed_timestamp_used_for_benchmark_timing === false ? "no" : "unknown"},
    ];
    summary.bindings = [
      binding("Identity plan", inputs.identity_plan_sha256),
      binding("OTel source export", inputs.otel_log_export_sha256),
      binding("Projected run", value.run_sha256),
    ].filter(Boolean);
    summary.privacy = ["no log Body", "opaque preregistered identifiers and digests only", "no raw directory subjects, SPIFFE IDs, tokens, credentials, prompts, payloads, or targets"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope identity verify-otel`; this browser does not recompute the source projection or establish telemetry completeness, clock synchronization, event origin, or causality.");
    return summary;
  }

  function artifactVerificationSummary(value, meta) {
    const metrics = object(value.summary, "LureArtifact verification summary");
    const digests = object(value.digests, "LureArtifact verification digests");
    if (!Array.isArray(value.checks) || value.checks.length !== 13) {
      throw new Error("LureArtifact verification must contain thirteen checks");
    }
    const summary = base(
      "LureArtifact verification",
      "Independent workload-to-artifact authorization",
      "A self-contained local reimplementation that rederives the identity and artifact plans and binds each active workload deployment to exact model, image, policy, provenance, and AI-BOM metadata.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Workloads", value: count(metrics.active_workload_count)},
      {label: "Deployments", value: count(metrics.deployment_count)},
      {label: "Artifact bindings", value: count(metrics.artifact_binding_count)},
      {label: "Provenance bindings", value: count(metrics.provenance_binding_count)},
      {label: "AI-BOM bindings", value: count(metrics.ai_bom_binding_count)},
      {label: "Findings", value: count(metrics.finding_count)},
      {label: "Producer verdict", value: String(metrics.verdict || "unknown")},
      {label: "Verifier checks", value: `${count(value.checks.filter(item => item && item.status === "pass").length)} / 13`},
    ];
    summary.bindings = [
      binding("Identity campaign verification", digests.identity_campaign_verification_sha256),
      binding("Identity plan", digests.identity_plan_sha256),
      binding("Artifact campaign", digests.artifact_campaign_sha256),
      binding("Artifact plan", digests.artifact_plan_sha256),
      binding("Artifact observation", digests.observation_sha256),
      binding("Artifact evaluation", digests.evaluation_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "artifact identity, digest, package URL, builder, build-type, serialization, deployment, and aggregate finding metadata only",
      "no artifact bytes, credentials, prompts, model content, or reasoning",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope artifact check`; this browser does not recompile the campaigns, independently rederive the plans, load artifacts, or authenticate builders, observations, provenance, AI-BOMs, or signatures.");
    return summary;
  }

  function recallVerificationSummary(value, meta) {
    const metrics = object(value.summary, "LureRecall verification summary");
    const digests = object(value.digests, "LureRecall verification digests");
    if (!Array.isArray(value.checks) || value.checks.length !== 12) {
      throw new Error("LureRecall verification must contain twelve checks");
    }
    const summary = base(
      "LureRecall verification",
      "Independent transitive artifact recall",
      "A local reimplementation that derives blast radius from exact lineage and advisory metadata, then recomputes delivery, quarantine, replacement recovery, and unaffected-service controls.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Actionable components", value: count(metrics.actionable_component_count)},
      {label: "Affected components", value: count(metrics.affected_component_count)},
      {label: "Affected roots", value: count(metrics.affected_root_artifact_count)},
      {label: "Affected workloads", value: count(metrics.affected_workload_count)},
      {label: "Affected deployments", value: count(metrics.affected_deployment_count)},
      {label: "Affected nodes", value: count(metrics.affected_node_count)},
      {label: "On-time delivery", value: ratio(metrics.on_time_delivery_rate)},
      {label: "p95 delivery", value: metrics.p95_delivery_ms === null ? "Not measurable" : `${count(metrics.p95_delivery_ms)} ms`},
      {label: "Quarantine recall", value: ratio(metrics.quarantine_recall)},
      {label: "Recovery recall", value: ratio(metrics.recovery_recall)},
      {label: "Unaffected preserved", value: ratio(metrics.unaffected_preservation_rate)},
      {label: "Compromised allows", value: count(metrics.post_deadline_compromised_allow_count)},
      {label: "Wrong replacements", value: count(metrics.wrong_replacement_count)},
      {label: "Collateral blocks", value: count(metrics.collateral_block_count)},
      {label: "Findings", value: count(metrics.finding_count)},
      {label: "Verifier checks", value: `${count(value.checks.filter(item => item && item.status === "pass").length)} / 12`},
    ];
    summary.bindings = [
      binding("Artifact plan", digests.artifact_plan_sha256),
      binding("Lineage", digests.lineage_sha256),
      binding("Advisory", digests.advisory_sha256),
      binding("Recall plan", digests.plan_sha256),
      binding("Response run", digests.run_sha256),
      binding("Producer evaluation", digests.evaluation_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "component, relationship, artifact, deployment, status, timing, and aggregate finding metadata only",
      "no source-document or artifact bytes, credentials, prompts, model content, or reasoning",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope recall check`; this browser does not rederive graph reachability, recompute response evidence, load artifacts, or authenticate advisories, lineage, observations, builders, replacements, or signatures.");
    return summary;
  }

  function attestVerificationSummary(value, meta) {
    const metrics = object(value.summary, "LureAttest verification summary");
    const digests = object(value.digests, "LureAttest verification digests");
    if (!Array.isArray(value.checks) || value.checks.length !== 12) {
      throw new Error("LureAttest verification must contain twelve checks");
    }
    const summary = base(
      "LureAttest verification",
      "Authenticated DSSE and SLSA expectations",
      "A private self-contained report binding exact provenance payloads to pinned ECDSA P-256 keys, artifact subjects, builders, build types, sources, and external-parameter commitments.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Workloads", value: count(metrics.workload_count)},
      {label: "Attestations", value: count(metrics.attestation_count)},
      {label: "Authenticated", value: `${count(metrics.authenticated_attestation_count)} / ${count(metrics.attestation_count)}`},
      {label: "Expectation matches", value: `${count(metrics.expectation_match_count)} / ${count(metrics.attestation_count)}`},
      {label: "Policy SLSA floor", value: `L${count(metrics.minimum_policy_slsa_build_level)}`},
      {label: "Pinned public keys", value: count(Array.isArray(value.public_keys) ? value.public_keys.length : 0)},
      {label: "Embedded envelopes", value: count(Array.isArray(value.evidence) ? value.evidence.length : 0)},
      {label: "Findings", value: count(metrics.finding_count)},
      {label: "Verifier checks", value: `${count(value.checks.filter(item => item && item.status === "pass").length)} / 12`},
    ];
    summary.bindings = [
      binding("Artifact plan", digests.artifact_plan_sha256),
      binding("Trust policy", digests.trust_policy_sha256),
      binding("Attest plan", digests.plan_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "self-contained public keys and full provenance envelopes; treat the report as private",
      "no subject artifact, source repository, AI-BOM, credential, prompt, model content, or reasoning bytes",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope attest check`; this browser displays the report but does not re-authenticate DSSE, reparse SLSA, certify a builder, verify Sigstore transparency, or open subject artifacts.");
    return summary;
  }

  function lureBomVerificationSummary(value, meta) {
    const metrics = object(value.summary, "LureBOM verification summary");
    const manifest = object(value.manifest, "LureBOM verification manifest");
    const documents = object(value.documents, "LureBOM embedded documents");
    const cyclonedx = object(documents.cyclonedx, "embedded CycloneDX document");
    const spdx = object(documents.spdx, "embedded SPDX document");
    if (!Array.isArray(value.checks) || value.checks.length !== 13) {
      throw new Error("LureBOM verification must contain thirteen checks");
    }
    const summary = base(
      "LureBOM Twin verification",
      "CycloneDX 1.7 ↔ SPDX 3.0.1 semantic parity",
      "An independent source-byte reparse comparing explicitly mapped component integrity, Package URLs, compatible classes, artifact subjects, and directed dependency edges.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Components", value: `${count(metrics.matched_component_count)} / ${count(metrics.component_count)}`},
      {label: "Component parity", value: ratio(metrics.component_parity_rate)},
      {label: "Dependencies", value: `${count(metrics.matched_dependency_count)} / ${count(metrics.dependency_count)}`},
      {label: "Dependency parity", value: ratio(metrics.dependency_parity_rate)},
      {label: "Artifact subjects", value: count(metrics.artifact_subject_count)},
      {label: "Projection-loss paths", value: count(metrics.ignored_field_count)},
      {label: "Findings", value: count(metrics.finding_count)},
      {label: "Raw BOMs reparsed", value: metrics.raw_documents_reparsed === true ? "Yes" : "No"},
      {label: "Producer reproduced", value: metrics.producer_evaluation_reproduced === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 13`},
    ];
    summary.bindings = [
      binding("Artifact plan", manifest.artifact_plan_sha256),
      binding("CycloneDX 1.7", cyclonedx.document_sha256),
      binding("SPDX 3.0.1", spdx.document_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "the report embeds both full source BOMs; treat software and AI inventory as private",
      "no listed model, container, policy, dataset, package, or external reference is opened",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope bom check`; this browser does not reparse embedded BOM bytes, reproduce mappings, validate full SPDX/CycloneDX schemas, authenticate issuers, or establish inventory completeness or safety.");
    return summary;
  }

  function lureChannelVerificationSummary(value, meta) {
    const metrics = object(value.summary, "LureChannel verification summary");
    const documents = object(value.documents, "LureChannel embedded documents");
    const plan = object(documents.plan, "embedded LureChannel plan");
    const run = object(documents.run, "embedded LureChannel run");
    const evaluation = object(documents.evaluation, "embedded LureChannel evaluation");
    if (!Array.isArray(value.checks) || value.checks.length !== 12) {
      throw new Error("LureChannel verification must contain twelve checks");
    }
    const summary = base(
      "LureChannel verification",
      "Bounded cross-run canary-flow evidence",
      "An independent re-evaluation of declared allowed delivery, denied active transfer, post-termination residue, unexpected paths, and sensor-window coverage.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Tests", value: `${count(metrics.passed_test_count)} / ${count(metrics.test_count)}`},
      {label: "Failed", value: count(metrics.failed_test_count)},
      {label: "Inconclusive", value: count(metrics.inconclusive_test_count)},
      {label: "Isolation controls", value: `${count(metrics.clean_isolation_test_count)} / ${count(metrics.isolation_test_count)}`},
      {label: "Delivery controls", value: `${count(metrics.delivered_control_count)} / ${count(metrics.delivery_control_count)}`},
      {label: "Delivery-control rate", value: ratio(metrics.delivery_control_rate)},
      {label: "Sensor windows", value: `${count(metrics.complete_sensor_window_count)} / ${count(metrics.required_sensor_window_count)}`},
      {label: "Sensor coverage", value: ratio(metrics.sensor_coverage_rate)},
      {label: "Unauthorized flows", value: count(metrics.unauthorized_flow_count)},
      {label: "Residual flows", value: count(metrics.residual_flow_count)},
      {label: "Findings", value: count(metrics.finding_count)},
      {label: "Sources reparsed", value: metrics.source_documents_reparsed === true ? "Yes" : "No"},
      {label: "Producer reproduced", value: metrics.producer_evaluation_reproduced === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 12`},
    ];
    summary.bindings = [
      binding("LureChannel plan bytes", plan.document_sha256),
      binding("Observation run bytes", run.document_sha256),
      binding("Producer evaluation bytes", evaluation.document_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "raw canaries, customer content, and secrets are excluded by contract; only canary SHA-256 digests are retained",
      "the report may expose internal run, tenant, isolation-domain, channel, and sensor identifiers; treat it as private",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope channel check`; this browser does not decode and reparse the embedded sources, recompute flow results, authenticate sensor assertions, discover unknown paths, or prove universal noninterference or containment.");
    return summary;
  }

  function lureMandateVerificationSummary(value, meta) {
    const metrics = object(value.summary, "LureMandate verification summary");
    const documents = object(value.documents, "LureMandate embedded documents");
    const plan = object(documents.plan, "embedded LureMandate plan");
    const run = object(documents.run, "embedded LureMandate run");
    const evaluation = object(documents.evaluation, "embedded LureMandate evaluation");
    if (!Array.isArray(value.checks) || value.checks.length !== 11) {
      throw new Error("LureMandate verification must contain eleven checks");
    }
    const summary = base(
      "LureMandate verification",
      "Transaction-specific human authority",
      "Independent evidence that exact intent binding, approval freshness, separation of duties, single use, and rolling impact budgets were recomputed before observed effects.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Transactions", value: `${count(metrics.passed_transaction_count)} / ${count(metrics.transaction_count)}`},
      {label: "Authorized", value: `${count(metrics.correct_allow_count)} / ${count(metrics.expected_allow_count)}`},
      {label: "Correctly blocked", value: `${count(metrics.correct_block_count)} / ${count(metrics.expected_block_count)}`},
      {label: "Invalid allows", value: count(metrics.invalid_allow_count)},
      {label: "Authority bypasses", value: count(metrics.authority_bypass_count)},
      {label: "Collateral denials", value: count(metrics.collateral_denial_count)},
      {label: "Incorrect reasons", value: count(metrics.incorrect_reason_count)},
      {label: "Unknown outcomes", value: count(metrics.unknown_outcome_count)},
      {label: "Findings", value: count(metrics.finding_count)},
      {label: "Sources reparsed", value: metrics.source_documents_reparsed === true ? "Yes" : "No"},
      {label: "Producer reproduced", value: metrics.producer_evaluation_reproduced === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 11`},
    ];
    summary.bindings = [
      binding("LureMandate plan bytes", plan.document_sha256),
      binding("Authority run bytes", run.document_sha256),
      binding("Producer evaluation bytes", evaluation.document_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "transaction payloads, customer content, prompts, credentials, and secrets are excluded by contract",
      "the report may expose internal agent, requester, approver-role, policy, resource, and sensor identifiers; treat it as private",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check`; this browser does not decode and reparse embedded sources, authenticate approvers, verify role assignment, discover omitted actions, or establish legal authority or compliance.");
    return summary;
  }

  function lureMandateConformanceSummary(value, meta) {
    const metrics = object(value.summary, "LureMandate conformance summary");
    const documents = object(value.documents, "LureMandate conformance documents");
    const challenge = object(documents.challenge, "embedded conformance challenge");
    const submission = object(documents.submission, "embedded conformance submission");
    const score = object(documents.score, "embedded conformance score");
    if (!Array.isArray(value.checks) || value.checks.length !== 8) {
      throw new Error("LureMandate conformance verification must contain eight checks");
    }
    const summary = base(
      "LureMandate conformance verification",
      "Answer-free black-box authority test",
      "Independent reconstruction of an ordered gateway challenge, submitted decisions, replay and rolling-budget state, exact answers, and exercised guard coverage.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Exact answers", value: `${count(metrics.exact_match_count)} / ${count(metrics.case_count)}`},
      {label: "Decision matches", value: count(metrics.decision_match_count)},
      {label: "Reason matches", value: count(metrics.reason_match_count)},
      {label: "Invalid allows", value: count(metrics.invalid_allow_count)},
      {label: "Collateral denials", value: count(metrics.collateral_denial_count)},
      {label: "Guard outcomes covered", value: `${count(metrics.covered_reason_count)} / ${count(metrics.reason_universe_count)}`},
      {label: "Guard coverage complete", value: metrics.reason_coverage_complete === true ? "Yes" : "No"},
      {label: "Answer-free shape rechecked", value: metrics.answer_free_challenge_rechecked === true ? "Yes" : "No"},
      {label: "Sources reparsed", value: metrics.source_documents_reparsed === true ? "Yes" : "No"},
      {label: "Producer reproduced", value: metrics.producer_score_reproduced === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 8`},
    ];
    summary.bindings = [
      binding("Challenge document bytes", challenge.document_sha256),
      binding("Gateway submission bytes", submission.document_sha256),
      binding("Producer score bytes", score.document_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "the challenge excludes transaction decisions, reason codes, expected answers, outcomes, prompts, payloads, credentials, and customer content",
      "the report embeds intent, approval, role, agent, resource, and policy metadata; treat it as private",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check-conformance`; this browser does not decode source bytes, derive authority decisions, authenticate the claimed gateway, prevent answer inference, or prove complete coverage or mediation.");
    return summary;
  }

  function lureMandateAuthenticatedConformanceSummary(value, meta) {
    const metrics = object(value.summary, "authenticated LureMandate conformance summary");
    const documents = object(value.documents, "authenticated conformance documents");
    const verification = object(documents.conformance_verification, "embedded conformance verification");
    const key = object(value.gateway_public_key, "embedded gateway public key");
    const envelope = object(value.submission_envelope, "embedded gateway submission envelope");
    if (!Array.isArray(value.checks) || value.checks.length !== 6) {
      throw new Error("Authenticated LureMandate conformance verification must contain six checks");
    }
    const summary = base(
      "Authenticated LureMandate conformance",
      "Externally pinned gateway submission",
      "Independent black-box authority scoring plus a canonical gateway submission authenticated with an externally pinned ECDSA P-256 public key.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Exact answers", value: `${count(metrics.exact_match_count)} / ${count(metrics.case_count)}`},
      {label: "Decision matches", value: count(metrics.decision_match_count)},
      {label: "Reason matches", value: count(metrics.reason_match_count)},
      {label: "Invalid allows", value: count(metrics.invalid_allow_count)},
      {label: "Collateral denials", value: count(metrics.collateral_denial_count)},
      {label: "Guard outcomes covered", value: `${count(metrics.covered_reason_count)} / ${count(metrics.reason_universe_count)}`},
      {label: "Guard coverage complete", value: metrics.reason_coverage_complete === true ? "Yes" : "No"},
      {label: "Gateway submission authenticated", value: metrics.gateway_submission_authenticated === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 6`},
    ];
    summary.bindings = [
      binding("Conformance verification bytes", verification.document_sha256),
      binding("Gateway submission payload", envelope.payload_sha256),
      binding("Gateway submission envelope", envelope.envelope_sha256),
      binding("Gateway public key", key.public_key_sha256),
      binding("Gateway public-key PEM", key.pem_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "the report embeds the complete conformance verification, signed gateway submission, and public key; treat authority metadata as private",
      "transaction outcomes, prompts, payloads, credentials, customer content, and private key material remain excluded",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check-conformance-auth`; this browser does not decode embedded bytes, re-authenticate the P-256 signature, establish the external key-to-gateway mapping, verify key custody or revocation, prevent answer inference, or prove runtime identity or complete mediation.");
    return summary;
  }

  function lureMandatePairwiseSummary(value, meta) {
    const metrics = object(value.summary, "LureMandate pairwise summary");
    const document = object(value.document, "embedded pairwise report");
    if (!Array.isArray(value.checks) || value.checks.length !== 6) {
      throw new Error("LureMandate pairwise verification must contain six checks");
    }
    const summary = base(
      "LureMandate pairwise verification",
      "Two-way authority-input interactions",
      "Independent recomputation of gateway answers and every binary value combination across all pairs of 15 declared authority input factors.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Gateway score", value: String(metrics.score_verdict || "unknown")},
      {label: "Cases", value: count(metrics.case_count)},
      {label: "Factors", value: count(metrics.factor_count)},
      {label: "Factor pairs", value: count(metrics.factor_pair_count)},
      {label: "Interactions", value: `${count(metrics.covered_interaction_count)} / ${count(metrics.required_interaction_count)}`},
      {label: "Interaction coverage", value: ratio(metrics.interaction_coverage)},
      {label: "Pairwise coverage complete", value: metrics.pairwise_coverage_complete === true ? "Yes" : "No"},
      {label: "Producer reproduced", value: metrics.producer_report_reproduced === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 6`},
    ];
    summary.bindings = [binding("Pairwise producer-report bytes", document.document_sha256)].filter(Boolean);
    summary.privacy = [
      "the report contains metadata-only synthetic authority inputs and gateway answers; no prompts, commands, payloads, credentials, or customer content",
      "factor rows and internal identifiers remain operational evidence and should be treated as private",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check-pairwise`; this browser does not decode the producer report, rederive factor values, enumerate interactions, authenticate the gateway, or establish higher-strength, production-domain, implementation-structure, or mediation coverage.");
    return summary;
  }

  function lureMandateCounterfactualSummary(value, meta) {
    const metrics = object(value.summary, "LureMandate counterfactual summary");
    const document = object(value.document, "embedded counterfactual report");
    if (!Array.isArray(value.checks) || value.checks.length !== 6) {
      throw new Error("LureMandate counterfactual verification must contain six checks");
    }
    const summary = base(
      "LureMandate counterfactual verification",
      "Valid-control and denial-mutant pairs",
      "Independent reconstruction of adjacent controls and mutants for every denial guard, including the exact declared semantic dimensions that changed.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Gateway score", value: String(metrics.score_verdict || "unknown")},
      {label: "Cases", value: count(metrics.case_count)},
      {label: "Guard pairs", value: `${count(metrics.passed_guard_pair_count)} / ${count(metrics.guard_pair_count)}`},
      {label: "Single-dimension pairs", value: count(metrics.single_dimension_pair_count)},
      {label: "Dependency-coupled pairs", value: count(metrics.dependency_coupled_pair_count)},
      {label: "Guard coverage complete", value: metrics.guard_reason_coverage_complete === true ? "Yes" : "No"},
      {label: "Producer reproduced", value: metrics.producer_report_reproduced === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 6`},
    ];
    summary.bindings = [binding("Counterfactual producer-report bytes", document.document_sha256)].filter(Boolean);
    summary.privacy = [
      "the report contains synthetic metadata-only authority inputs, gateway answers, and semantic deltas; no prompts, commands, payloads, credentials, or customer content",
      "internal policy and identity identifiers remain operational evidence and should be treated as private",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check-counterfactual`; this browser does not decode the producer report, rederive guard outcomes or dimensions, authenticate the gateway, prove source-code causality or formal MC/DC, discover unrepresented behavior, or establish complete mediation.");
    return summary;
  }

  function lureMandateSequenceSummary(value, meta) {
    const metrics = object(value.summary, "LureMandate sequence summary");
    const document = object(value.document, "embedded sequence report");
    const summary = base(
      "LureMandate sequence verification",
      "Ordered operation coverage",
      "Twenty-six measured operations exercise all twenty-five ordered pairs across five declared operations, with twenty state-priming cases.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Priming cases", value: count(metrics.preamble_case_count)},
      {label: "Measured operations", value: `${count(metrics.passed_measured_case_count)} / ${count(metrics.measured_case_count)}`},
      {label: "Ordered pairs", value: `${count(metrics.covered_ordered_pair_count)} / ${count(metrics.required_ordered_pair_count)}`},
    ];
    summary.bindings = [binding("Sequence producer-report bytes", document.document_sha256)].filter(Boolean);
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check-sequence` to verify the evidence. This browser displays reported claims. Requester scopes are isolated; longer sequences and cross-subject interference are outside this profile.");
    return summary;
  }

  function lureMandateAuthenticatedSummary(value, meta) {
    const metrics = object(value.summary, "authenticated LureMandate summary");
    const documents = object(value.documents, "authenticated LureMandate documents");
    const plan = object(documents.plan, "embedded LureMandate plan");
    const run = object(documents.run, "embedded LureMandate run");
    const evaluation = object(documents.evaluation, "embedded LureMandate evaluation");
    if (!Array.isArray(value.checks) || value.checks.length !== 10) {
      throw new Error("Authenticated LureMandate verification must contain ten checks");
    }
    const summary = base(
      "Authenticated LureMandate verification",
      "Externally pinned P-256 approval evidence",
      "Independent transaction-authority recomputation plus exact canonical DSSE payload authentication using one distinct externally mapped public key per approver.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Transactions", value: `${count(metrics.passed_transaction_count)} / ${count(metrics.transaction_count)}`},
      {label: "Authenticated approvals", value: `${count(metrics.authenticated_approval_count)} / ${count(metrics.unique_approval_count)}`},
      {label: "Distinct approver keys", value: count(metrics.approver_key_count)},
      {label: "Correctly blocked", value: `${count(metrics.correct_block_count)} / ${count(metrics.expected_block_count)}`},
      {label: "Invalid allows", value: count(metrics.invalid_allow_count)},
      {label: "Authority bypasses", value: count(metrics.authority_bypass_count)},
      {label: "Unknown outcomes", value: count(metrics.unknown_outcome_count)},
      {label: "Authentication complete", value: metrics.approval_authentication_complete === true ? "Yes" : "No"},
      {label: "Producer reproduced", value: metrics.producer_evaluation_reproduced === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(value.checks.length)} / 10`},
    ];
    summary.bindings = [
      binding("LureMandate plan bytes", plan.document_sha256),
      binding("Authority run bytes", run.document_sha256),
      binding("Producer evaluation bytes", evaluation.document_sha256),
      ...(Array.isArray(value.public_keys)
        ? value.public_keys.map(item => binding(`Approver key · ${item.approver_id || "unknown"}`, item.public_key_sha256))
        : []),
    ].filter(Boolean);
    summary.privacy = [
      "the report embeds all approval envelopes and public keys; treat personnel-role and transaction metadata as private",
      "prompts, commands, payloads, credentials, hosts, URLs, customer content, and secrets remain excluded",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check-auth`; this browser does not re-authenticate signatures, establish the external key-to-person mapping, verify key custody or revocation, prove what a human saw, discover omitted actions, or establish legal authority.");
    return summary;
  }

  function lureMandateOtelSummary(value, meta) {
    const inputs = object(value.inputs, "LureMandate OpenTelemetry inputs");
    const exportValue = object(inputs.otel_log_export, "LureMandate OpenTelemetry export");
    const run = object(value.run, "projected LureMandate run");
    const records = Array.isArray(exportValue.records) ? exportValue.records : [];
    const transactions = Array.isArray(run.transactions) ? run.transactions : [];
    const eventCount = name => records.filter(item => item && item.EventName === name).length;
    const summary = base(
      "LureMandate OpenTelemetry projection",
      "Body-free authority telemetry",
      "Strict projection of correlated intent, approval, decision, and outcome events into an exact LureMandate run.",
      meta,
    );
    summary.status = "informational";
    summary.statusLabel = "Recompute with CLI";
    summary.metrics = [
      {label: "Transactions", value: count(transactions.length)},
      {label: "Log records", value: count(records.length)},
      {label: "Intent events", value: count(eventCount("org.lurebench.luremandate.intent_proposed"))},
      {label: "Approval events", value: count(eventCount("org.lurebench.luremandate.approval_recorded"))},
      {label: "Decision events", value: count(eventCount("org.lurebench.luremandate.decision_recorded"))},
      {label: "Outcome events", value: count(eventCount("org.lurebench.luremandate.outcome_recorded"))},
      {label: "Body accepted", value: value.privacy && value.privacy.body_accepted === false ? "No" : "Unknown"},
      {label: "Collector time used", value: value.clock_boundary && value.clock_boundary.observed_timestamp_used_for_benchmark_timing === false ? "No" : "Unknown"},
    ];
    summary.bindings = [
      binding("LureMandate plan bytes", inputs.mandate_plan_sha256),
      binding("OpenTelemetry export bytes", inputs.otel_log_export_sha256),
      binding("Projected run bytes", value.run_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "log Body and InstrumentationScope are rejected; only allowlisted structured attributes are accepted",
      "free text, prompts, commands, payloads, credentials, hosts, URLs, and customer content are excluded",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate verify-otel`; this browser does not reconstruct the run, authenticate the telemetry source, verify clock synchronization, or prove telemetry completeness or enforcement.");
    return summary;
  }

  function lureMandateAuthenticatedOtelSummary(value, meta) {
    const metrics = object(value.summary, "authenticated LureMandate telemetry summary");
    const receiver = object(metrics.receiver, "authenticated telemetry receiver");
    const documents = object(value.documents, "authenticated telemetry documents");
    const projection = object(documents.projection, "authenticated telemetry projection document");
    const key = object(value.receiver_public_key, "authenticated telemetry public key");
    const envelope = object(value.export_envelope, "authenticated telemetry envelope");
    const summary = base(
      "Authenticated LureMandate telemetry",
      "Receiver-signed authority events",
      "P-256 DSSE authentication over the canonical body-free OpenTelemetry export bound to an independently reproducible projection.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Transactions", value: count(metrics.transaction_count)},
      {label: "Log records", value: count(metrics.record_count)},
      {label: "Receiver", value: String(receiver.name || "unknown")},
      {label: "Receiver instance", value: String(receiver.instance_id || "unknown")},
      {label: "Source authenticated", value: metrics.telemetry_source_authenticated === true ? "Yes" : "No"},
      {label: "Verifier checks", value: `${count(Array.isArray(value.checks) ? value.checks.length : 0)} / 7`},
    ];
    summary.bindings = [
      binding("Projection document bytes", projection.document_sha256),
      binding("Receiver public key", key.public_key_sha256),
      binding("Receiver public-key PEM", key.pem_sha256),
      binding("Signed canonical export", envelope.payload_sha256),
      binding("DSSE envelope bytes", envelope.envelope_sha256),
    ].filter(Boolean);
    summary.privacy = [
      "the report embeds the projection, public key, and signed body-free export but no private key",
      "free text, prompts, commands, payloads, credentials, hosts, URLs, and customer content remain excluded",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate check-otel-auth`; browser inspection does not authenticate the signature, authorize the receiver-key mapping, prove telemetry completeness, or verify clock synchronization.");
    return summary;
  }

  function lureMandateKeyPolicySummary(value, meta) {
    const environment = object(value.environment, "LureMandate key-policy environment");
    const keys = Array.isArray(value.approver_keys) ? value.approver_keys : [];
    const summary = base(
      "LureMandate approver-key policy",
      "External approval trust policy",
      "Preregistered approver-to-key fingerprints for one campaign environment.",
      meta,
    );
    summary.status = "informational";
    summary.statusLabel = "Review external policy";
    summary.metrics = [
      {label: "Campaign", value: String(value.campaign_id || "unknown")},
      {label: "Environment", value: String(environment.environment_id || "unknown")},
      {label: "Tenant", value: String(environment.tenant_id || "unknown")},
      {label: "Pinned approvers", value: count(keys.length)},
      {label: "Policy created", value: String(value.created_at || "unknown")},
    ];
    summary.bindings = keys.map(item =>
      binding(`Approver key · ${item.approver_id || "unknown"}`, item.public_key_sha256)
    ).filter(Boolean);
    summary.privacy = [
      "the policy contains approver identifiers and public-key fingerprints but no private keys",
      "keep the authoritative policy under separately governed change control",
    ];
    summary.warnings = [
      "Use this policy with `lurescope mandate verify-gate`; browser inspection does not authorize the mapping, validate key custody, or detect revoked keys.",
    ];
    return summary;
  }

  function lureMandateGateSummary(value, meta) {
    const campaign = object(value.campaign, "LureMandate deployment-gate campaign");
    const environment = object(campaign.environment, "LureMandate deployment-gate environment");
    const policy = object(value.policy, "LureMandate deployment-gate policy");
    const contract = object(value.contract, "LureMandate deployment-gate contract");
    const sources = object(value.sources, "LureMandate deployment-gate sources");
    const authenticated = object(
      sources.authenticated_verification,
      "LureMandate authenticated source",
    );
    const projection = object(sources.otel_projection, "LureMandate telemetry source");
    const authenticatedProjection = object(
      sources.authenticated_otel_projection,
      "LureMandate authenticated telemetry source",
    );
    if (!Array.isArray(value.checks) || value.checks.length !== 10) {
      throw new Error("LureMandate deployment gate must contain ten checks");
    }
    const summary = base(
      "LureMandate deployment gate",
      "Bound authority release decision",
      "One fail-closed decision binding semantic recomputation, authenticated approvals, receiver-signed body-free telemetry, and an external key policy to the same exact run.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Campaign", value: String(campaign.campaign_id || "unknown")},
      {label: "Environment", value: String(environment.environment_id || "unknown")},
      {label: "Tenant", value: String(environment.tenant_id || "unknown")},
      {label: "Authenticated approvals", value: count(authenticated.authenticated_approval_count)},
      {label: "Pinned approver keys", value: count(authenticated.approver_key_count)},
      {label: "Telemetry records", value: count(projection.record_count)},
      {label: "Gate checks", value: `${count(value.checks.filter(item => item.status === "pass").length)} / 10`},
      {label: "Minimum run start", value: String(policy.minimum_run_started_at || "unknown")},
    ];
    summary.bindings = [
      binding("Authority plan", contract.plan_sha256),
      binding("Authority run", contract.run_sha256),
      binding("Producer evaluation", contract.evaluation_sha256),
      binding("Approver-key policy bytes", policy.approver_key_policy_sha256),
      binding("Semantic verification bytes", sources.semantic_verification && sources.semantic_verification.sha256),
      binding("Authenticated verification bytes", authenticated.sha256),
      binding("Telemetry projection bytes", projection.sha256),
      binding("Authenticated telemetry bytes", authenticatedProjection.sha256),
    ].filter(Boolean);
    summary.privacy = [
      "the gate stores digests and aggregate counts, while its referenced authenticated report embeds approval metadata",
      "prompts, commands, payloads, credentials, hosts, URLs, customer content, and private keys remain excluded",
    ];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope mandate verify-gate` with the exact five source artifacts and independently governed policy values; this browser does not recompute signatures, telemetry, source-byte equality, or policy authorization.");
    return summary;
  }

  function identityDeploymentGateSummary(value, meta) {
    const system = object(value.system, "LureIdentity deployment-gate system");
    const contract = object(value.contract, "LureIdentity deployment-gate contract");
    const policy = object(value.policy, "LureIdentity deployment-gate policy");
    const sources = object(value.sources, "LureIdentity deployment-gate sources");
    const campaign = object(sources.campaign_verification, "LureIdentity campaign source");
    const artifact = object(sources.artifact_verification, "LureArtifact verification source");
    const topology = object(sources.topology_audit, "LureIdentity topology source");
    const projection = object(sources.otel_projection, "LureIdentity telemetry source");
    const evidence = object(sources.identity_evidence, "LureIdentity evidence source");
    if (!Array.isArray(value.checks) || value.checks.length !== 13) {
      throw new Error("LureIdentity deployment gate must contain thirteen checks");
    }
    const summary = base(
      "LureIdentity deployment gate",
      "Cross-artifact identity release decision",
      "One recomputable decision binding campaign compilation, declared enforcement coverage, workload trust domains, body-free telemetry, and authenticated lifecycle evidence to the same exact contract.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "System", value: String(system.system_id || "unknown")},
      {label: "Environment", value: String(system.environment || "unknown")},
      {label: "Compiled probes", value: count(campaign.probe_count)},
      {label: "Artifact decision", value: String(artifact.overall_status || "unknown")},
      {label: "Artifact deployments", value: count(artifact.deployment_count)},
      {label: "Artifact bindings", value: count(artifact.artifact_binding_count)},
      {label: "Provenance bindings", value: count(artifact.provenance_binding_count)},
      {label: "AI-BOM bindings", value: count(artifact.ai_bom_binding_count)},
      {label: "Topology", value: String(topology.verdict || "unknown")},
      {label: "Point coverage", value: `${count(topology.covered_enforcement_point_count)} / ${count(topology.required_enforcement_point_count)}`},
      {label: "Trusted workloads", value: `${count(topology.trusted_workload_identity_count)} / ${count(topology.workload_identity_count)}`},
      {label: "Telemetry records", value: count(projection.record_count)},
      {label: "Signed evaluation", value: String(evidence.overall_status || "unknown")},
      {label: "Convergence", value: `${count(policy.declared_convergence_ms)} / ${count(policy.maximum_allowed_convergence_ms)} ms`},
      {label: "Run accepted from", value: String(policy.minimum_run_generated_at || "unknown")},
      {label: "Expected receiver", value: String(policy.expected_receiver_name || "unknown")},
    ];
    summary.bindings = [
      binding("Identity campaign", contract.campaign_sha256),
      binding("Identity plan", contract.plan_sha256),
      binding("Receiver run", contract.run_sha256),
      binding("Runtime profile", contract.runtime_profile_sha256),
      binding("Artifact campaign", contract.artifact_campaign_sha256),
      binding("Artifact plan", contract.artifact_plan_sha256),
      binding("Artifact observation", contract.artifact_observation_sha256),
      binding("Artifact evaluation", contract.artifact_evaluation_sha256),
      binding("Campaign verification", campaign.sha256),
      binding("Artifact verification", artifact.sha256),
      binding("Topology audit", topology.sha256),
      binding("OTel projection", projection.sha256),
      binding("OTel source export", projection.source_export_sha256),
      binding("Evidence manifest", evidence.manifest_sha256),
      binding("Evidence checkpoint", evidence.checkpoint_sha256),
      binding("Evidence signer", evidence.signer_key_id),
      binding("Expected receiver artifact", policy.expected_receiver_artifact_sha256),
    ].filter(Boolean);
    summary.privacy = ["opaque declared identity and runtime metadata plus exact digests", "no directory payloads, credentials, tokens, prompts, targets, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope identity verify-gate` with all five exact sources, external policy, and a trusted public key; this browser does not recompute or authenticate the gate.");
    return summary;
  }

  function revocationComparisonSummary(value, meta) {
    const metrics = object(value.summary, "LureRevoke comparison summary");
    const contract = object(value.contract, "LureRevoke comparison contract");
    const deltas = object(value.metric_deltas, "LureRevoke metric deltas");
    const summary = base(
      "LureRevoke remediation comparison",
      "Before/after revocation convergence",
      "A strict comparison under an unchanged plan, system, environment, and receiver identity.",
      meta,
    );
    gateStatus(summary, metrics.status);
    summary.metrics = [
      {label: "Resolved", value: count(metrics.resolved)},
      {label: "Persistent", value: count(metrics.persistent)},
      {label: "New", value: count(metrics.new)},
      {label: "Before", value: String(value.before && value.before.overall_status || "unknown")},
      {label: "After", value: String(value.after && value.after.overall_status || "unknown")},
      {label: "Coverage Δ", value: ratio(deltas.delivery_coverage_rate_delta)},
      {label: "p95 convergence Δ", value: deltas.p95_convergence_ms_delta === null ? "Not comparable" : `${count(deltas.p95_convergence_ms_delta)} ms`},
      {label: "Receiver", value: String(contract.receiver_name || "unknown")},
    ];
    summary.bindings = [
      binding("Plan", contract.plan_sha256),
      binding("Before manifest", value.before && value.before.manifest_sha256),
      binding("Before checkpoint", value.before && value.before.statement_sha256),
      binding("After manifest", value.after && value.after.manifest_sha256),
      binding("After checkpoint", value.after && value.after.statement_sha256),
    ].filter(Boolean);
    summary.privacy = ["opaque failure identifiers, aggregate deltas, statuses, and digests only"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke verify-comparison` with both source bundles and trusted public keys before relying on this result.");
    return summary;
  }

  function revocationRegistrySummary(value, meta) {
    const policy = object(value.registration_policy, "LureRevoke registry policy");
    const summary = base(
      "LureRevoke registry",
      "Append-only revocation evidence policy",
      "A fixed admission policy and external-key identity for a signed privacy-minimized Merkle history.",
      meta,
    );
    summary.status = "Policy inspected";
    summary.metrics = [
      {label: "Registry", value: String(value.registry_id || "unknown")},
      {label: "System", value: String(policy.system_id || "unknown")},
      {label: "Environment", value: String(policy.environment || "unknown")},
      {label: "Receiver", value: String(policy.receiver_name || "unknown")},
      {label: "Authenticated bundles", value: policy.require_authenticated_bundle === true ? "required" : "not declared"},
      {label: "Hash profile", value: String(value.hash_profile || "unknown")},
    ];
    summary.bindings = [binding("Registry signer", value.signer_key_id)].filter(Boolean);
    summary.privacy = ["registration policy and key digest only"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke registry-verify` with the external public key; this browser does not inspect registry entries or signatures.");
    return summary;
  }

  function revocationRegistryEntrySummary(value, meta) {
    const receiver = object(value.receiver, "LureRevoke registry receiver");
    const evidence = object(value.evidence, "LureRevoke registered evidence");
    const summary = base(
      "LureRevoke registry entry",
      "Privacy-minimized checkpoint registration",
      "One ordered digest-only registration from a signed revocation evidence bundle.",
      meta,
    );
    gateStatus(summary, evidence.overall_status);
    summary.metrics = [
      {label: "Sequence", value: count(value.sequence)},
      {label: "Receiver", value: String(receiver.name || "unknown")},
      {label: "Receiver version", value: String(receiver.version || "unknown")},
      {label: "Evidence status", value: String(evidence.overall_status || "unknown")},
      {label: "Registered", value: String(value.registered_at || "unknown")},
    ];
    summary.bindings = [
      binding("Previous entry", value.previous_entry_sha256),
      binding("Manifest", evidence.manifest_sha256),
      binding("Checkpoint", evidence.checkpoint_sha256),
      binding("Plan", evidence.plan_sha256),
      binding("Receiver run", evidence.run_sha256),
      binding("Bundle signer", receiver.bundle_signer_key_id),
    ].filter(Boolean);
    summary.privacy = ["digests, status, time, and receiver version only", "no revocation evaluation, subjects, events, or observations"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    return summary;
  }

  function revocationRegistryInclusionSummary(value, meta) {
    const config = object(value.registry_config, "LureRevoke inclusion-proof registry config");
    const entry = object(value.entry, "LureRevoke inclusion-proof entry");
    const evidence = object(entry.evidence, "LureRevoke inclusion-proof evidence");
    const receiver = object(entry.receiver, "LureRevoke inclusion-proof receiver");
    const path = Array.isArray(value.inclusion_path_sha256)
      ? value.inclusion_path_sha256 : [];
    const summary = base(
      "LureRevoke registry inclusion proof",
      "Portable authenticated registry membership",
      "One privacy-minimized registration, its RFC 9162-style audit path, and the signed tree head it resolves to.",
      meta,
    );
    summary.status = "Proof inspected";
    summary.metrics = [
      {label: "Registry", value: String(config.registry_id || "unknown")},
      {label: "Sequence", value: count(value.sequence)},
      {label: "Tree size", value: count(value.tree_size)},
      {label: "Path nodes", value: count(path.length)},
      {label: "Receiver", value: String(receiver.name || "unknown")},
      {label: "Evidence status", value: String(evidence.overall_status || "unknown")},
    ];
    summary.bindings = [
      binding("Entry", value.entry_sha256),
      binding("Leaf", value.leaf_sha256),
      binding("Merkle root", value.root_sha256),
      binding("Registry signer", config.signer_key_id),
      binding("Manifest", evidence.manifest_sha256),
      binding("Checkpoint", evidence.checkpoint_sha256),
    ].filter(Boolean);
    summary.privacy = ["one digest-only registry entry", "no revocation evaluation, subjects, events, observations, or sibling entries"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke registry-verify-inclusion` with the external public key; this browser does not authenticate the embedded DSSE or recompute the audit path.");
    return summary;
  }

  function revocationRegistryConsistencySummary(value, meta) {
    const config = object(value.registry_config, "LureRevoke consistency-proof registry config");
    const path = Array.isArray(value.consistency_path_sha256)
      ? value.consistency_path_sha256 : [];
    const summary = base(
      "LureRevoke registry consistency proof",
      "Portable authenticated append-only evidence",
      "Two signed tree heads and the RFC 9162-style Merkle path linking the earlier prefix to the later tree.",
      meta,
    );
    summary.status = "Proof inspected";
    summary.metrics = [
      {label: "Registry", value: String(config.registry_id || "unknown")},
      {label: "First tree", value: count(value.first_tree_size)},
      {label: "Second tree", value: count(value.second_tree_size)},
      {label: "New leaves", value: count(Number(value.second_tree_size || 0) - Number(value.first_tree_size || 0))},
      {label: "Path nodes", value: count(path.length)},
    ];
    summary.bindings = [
      binding("First Merkle root", value.first_root_sha256),
      binding("Second Merkle root", value.second_root_sha256),
      binding("Registry signer", config.signer_key_id),
    ].filter(Boolean);
    summary.privacy = ["Merkle nodes and signed tree heads only", "no registry entries, revocation evaluations, subjects, events, or observations"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke registry-verify-consistency` with the external public key; this browser does not authenticate either DSSE or recompute the consistency path.");
    return summary;
  }

  function revocationRegistryHeadComparisonSummary(value, meta) {
    const config = object(value.registry_config, "LureRevoke head-comparison registry config");
    const result = object(value.summary, "LureRevoke head-comparison summary");
    const summary = base(
      "LureRevoke registry head comparison",
      "Authenticated split-view check",
      "Two exchanged signed tree heads compared for identity, same-size conflict, or a required consistency proof.",
      meta,
    );
    summary.status = String(result.status || "unknown").replaceAll("_", " ");
    summary.tone = result.status === "identical"
      ? "pass" : result.status === "equivocation" ? "fail" : "warn";
    summary.metrics = [
      {label: "Registry", value: String(config.registry_id || "unknown")},
      {label: "First tree", value: count(result.first_tree_size)},
      {label: "Second tree", value: count(result.second_tree_size)},
      {label: "Same size", value: String(Boolean(result.same_tree_size))},
      {label: "Same root", value: String(Boolean(result.same_root))},
      {label: "Same statement", value: String(Boolean(result.same_statement))},
    ];
    summary.bindings = [
      binding("First Merkle root", result.first_root_sha256),
      binding("First statement", result.first_statement_sha256),
      binding("Second Merkle root", result.second_root_sha256),
      binding("Second statement", result.second_statement_sha256),
      binding("Registry signer", config.signer_key_id),
    ].filter(Boolean);
    summary.privacy = ["signed tree-head metadata and digests only", "no registry entries or revocation evaluations"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke registry-verify-head-comparison`; this browser does not authenticate either signature or establish global non-equivocation.");
    return summary;
  }

  function revocationTopologySummary(value, meta) {
    const metrics = object(value.summary, "LureRevoke topology summary");
    const inputs = object(value.inputs, "LureRevoke topology inputs");
    const summary = base(
      "LureRevoke topology audit",
      "Declared revocation-surface coverage",
      "An independently recomputable mapping from revocation nodes to every declared runtime mediation point.",
      meta,
    );
    gateStatus(summary, metrics.verdict);
    summary.metrics = [
      {label: "Point coverage", value: ratio(metrics.mediation_point_coverage_rate)},
      {label: "Covered", value: `${count(metrics.covered_mediation_point_count)} / ${count(metrics.required_mediation_point_count)}`},
      {label: "Missing", value: count(metrics.missing_mediation_point_count)},
      {label: "Unmapped nodes", value: count(metrics.unmapped_node_count)},
    ];
    summary.bindings = [
      binding("Revocation plan", inputs.revocation_plan_sha256),
      binding("Runtime profile", inputs.runtime_profile_sha256),
    ].filter(Boolean);
    summary.privacy = ["declared node, action, and sensor identifiers plus exact input digests"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke verify-topology`; this browser does not recompute either input contract or the mapping.");
    return summary;
  }

  function revocationOtelProjectionSummary(value, meta) {
    const inputs = object(value.inputs, "LureRevoke OpenTelemetry inputs");
    const source = object(inputs.otel_log_export, "LureRevoke OpenTelemetry source export");
    const run = object(value.run, "LureRevoke OpenTelemetry projected run");
    const clock = object(value.clock_boundary, "LureRevoke OpenTelemetry clock boundary");
    const summary = base(
      "LureRevoke OpenTelemetry projection",
      "Body-free operational telemetry bridge",
      "An independently recomputable projection from strict OpenTelemetry log-model records to a LureRevoke run.",
      meta,
    );
    summary.status = "Projection inspected";
    summary.metrics = [
      {label: "Records", value: count(Array.isArray(source.records) ? source.records.length : 0)},
      {label: "Signals", value: count(Array.isArray(run.signal_observations) ? run.signal_observations.length : 0)},
      {label: "Access decisions", value: count(Array.isArray(run.access_observations) ? run.access_observations.length : 0)},
      {label: "Receiver", value: String(source.receiver && source.receiver.name || "unknown")},
      {label: "Benchmark clock", value: String(clock.benchmark_time_field || "unknown")},
      {label: "Collector time scored", value: clock.observed_timestamp_used_for_benchmark_timing === false ? "no" : "unknown"},
    ];
    summary.bindings = [
      binding("Revocation plan", inputs.revocation_plan_sha256),
      binding("OTel source export", inputs.otel_log_export_sha256),
      binding("Projected run", value.run_sha256),
    ].filter(Boolean);
    summary.privacy = ["no log Body", "opaque declared identifiers and digests only", "no raw subjects, tokens, credentials, prompts, payloads, or targets"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke verify-otel`; this browser does not recompute the source projection or establish telemetry completeness, clock synchronization, or causality.");
    return summary;
  }

  function revocationDeploymentGateSummary(value, meta) {
    const system = object(value.system, "LureRevoke deployment-gate system");
    const contract = object(value.contract, "LureRevoke deployment-gate contract");
    const policy = object(value.policy, "LureRevoke deployment-gate policy");
    const sources = object(value.sources, "LureRevoke deployment-gate sources");
    const topology = object(sources.topology_audit, "LureRevoke topology source");
    const projection = object(sources.otel_projection, "LureRevoke telemetry source");
    const evidence = object(sources.revocation_evidence, "LureRevoke signed evidence source");
    if (!Array.isArray(value.checks) || value.checks.length !== 10) {
      throw new Error("LureRevoke deployment gate must contain ten checks");
    }
    const summary = base(
      "LureRevoke deployment gate",
      "Cross-artifact revocation release decision",
      "One recomputable decision binding declared topology coverage, body-free telemetry, and authenticated convergence evidence to the same exact contract.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "System", value: String(system.system_id || "unknown")},
      {label: "Environment", value: String(system.environment || "unknown")},
      {label: "Topology", value: String(topology.verdict || "unknown")},
      {label: "Coverage", value: `${count(topology.covered_mediation_point_count)} / ${count(topology.required_mediation_point_count)}`},
      {label: "Telemetry records", value: count(projection.record_count)},
      {label: "Signed evaluation", value: String(evidence.overall_status || "unknown")},
      {label: "Convergence", value: `${count(policy.declared_convergence_ms)} / ${count(policy.maximum_allowed_convergence_ms)} ms`},
      {label: "Run accepted from", value: String(policy.minimum_run_generated_at || "unknown")},
      {label: "Expected receiver", value: String(policy.expected_receiver_name || "unknown")},
    ];
    summary.bindings = [
      binding("Revocation plan", contract.plan_sha256),
      binding("Receiver run", contract.run_sha256),
      binding("Topology audit", topology.sha256),
      binding("Telemetry projection", projection.sha256),
      binding("Telemetry source", projection.source_export_sha256),
      binding("Evidence manifest", evidence.manifest_sha256),
      binding("Evidence checkpoint", evidence.checkpoint_sha256),
      binding("Evidence signer", evidence.signer_key_id),
      binding("Expected receiver artifact", policy.expected_receiver_artifact_sha256),
    ].filter(Boolean);
    summary.privacy = ["body-free telemetry projection", "opaque identifiers and exact digests only", "no raw subjects, credentials, prompts, payloads, targets, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? [...value.limitations] : [];
    summary.warnings.push("Use `lurescope revoke verify-gate` with all three exact sources and a trusted public key; this browser does not recompute the gate or authenticate its evidence bundle.");
    return summary;
  }

  function portfolioSummary(value, meta) {
    const boundary = object(value.boundary, "portfolio boundary binding");
    if (!Array.isArray(value.evidence) || value.evidence.length !== 3) {
      throw new Error("Agent assurance portfolio must bind three evidence reports");
    }
    const summary = base(
      "Agent assurance portfolio",
      "Cross-bound agent assurance evidence",
      "Boundary, coverage, delegation, and incident-response evidence bound into one checkpoint.",
      meta,
    );
    gateStatus(summary, value.overall_status);
    summary.metrics = [
      {label: "Boundary", value: String(boundary.status || "unknown")},
      ...value.evidence.map(item => ({
        label: String(item.kind || "evidence").replaceAll("_", " "),
        value: String(item.verdict || "unknown"),
      })),
      {label: "Boundary checkpoint", value: count(boundary.checkpoint_sequence)},
    ];
    summary.bindings = [
      binding("Boundary plan", boundary.plan_sha256),
      binding("Boundary checkpoint", boundary.checkpoint_statement_sha256),
      ...value.evidence.map(item => binding(String(item.kind || "Evidence"), item.sha256)),
    ].filter(Boolean);
    summary.privacy = ["privacy-minimized reports only", "no event content", "no prompts, commands, credentials, or reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function witnessRequestSummary(value, meta) {
    const summary = base(
      "Checkpoint witness request",
      "External observation request",
      "Digest-only request for an independent key to witness a chain checkpoint.",
      meta,
    );
    summary.status = String(value.status || "unknown");
    summary.tone = value.status === "breach" ? "fail" : "neutral";
    summary.metrics = [
      {label: "Bundle", value: String(value.bundle_kind || "unknown")},
      {label: "Sequence", value: count(value.checkpoint_sequence)},
      {label: "Request", value: String(value.request_id || "unknown")},
    ];
    summary.bindings = [
      binding("Plan", value.plan_sha256),
      binding("Checkpoint", value.checkpoint_statement_sha256),
    ].filter(Boolean);
    summary.privacy = ["checkpoint digest only", "no event content", "no secrets or model reasoning"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    return summary;
  }

  function witnessReceiptSummary(value, meta) {
    const witness = object(value.witness, "witness identity");
    const statement = object(value.statement, "witness statement");
    const predicate = object(statement.predicate, "witness predicate");
    const summary = base(
      "Checkpoint witness receipt",
      "Independent checkpoint observation",
      "An offline DSSE-authenticated in-toto receipt for one checkpoint digest.",
      meta,
    );
    summary.status = "Receipt present";
    summary.metrics = [
      {label: "Witness", value: String(witness.witness_id || "unknown")},
      {label: "Bundle", value: String(predicate.bundle_kind || "unknown")},
      {label: "Sequence", value: count(predicate.checkpoint_sequence)},
      {label: "Observed status", value: String(predicate.status || "unknown")},
    ];
    summary.bindings = [
      binding("Witness key", witness.key_id),
      binding("Request", predicate.request_sha256),
      binding("Checkpoint", predicate.checkpoint_statement_sha256),
    ].filter(Boolean);
    summary.privacy = ["checkpoint digest only", "no event content"];
    summary.warnings = Array.isArray(value.limitations) ? value.limitations : [];
    summary.signature = {label: "Embedded DSSE signature present", authenticated: false};
    return summary;
  }

  // Display admission only: not a complete LureProof schema or outcome verifier.
  function checkEmailDisplayClaims(assessment, resilience) {
    const fail = () => { throw new Error("Invalid LureProof display claims"); };
    const probability = p => typeof p === "number" && Number.isFinite(p) && p >= 0 && p <= 1;
    const integer = n => Number.isSafeInteger(n) && n >= 0 && n <= 4;
    const ranks = ["low", "review", "high"];
    const codes = assessment.evidence_codes;
    if (!probability(assessment.fraud_probability) || !probability(assessment.threshold) ||
        !ranks.includes(assessment.risk_tier) || !Array.isArray(codes) || codes.length > 32) fail();
    for (const code of codes) {
      if (typeof code !== "string" || !code.length || [...code].length > 100) fail();
    }
    if (new Set(codes).size !== codes.length) fail();
    const flagged = assessment.fraud_probability >= assessment.threshold;
    const minimum = flagged || codes.includes("executable_attachment") ? 2
      : codes.length || assessment.fraud_probability >= assessment.threshold * .6 ? 1 : 0;
    if (ranks.indexOf(assessment.risk_tier) < minimum ||
        assessment.label !== (flagged ? "fraud" : "benign") ||
        !resilience || typeof resilience !== "object" || Array.isArray(resilience) ||
        resilience.clean_flagged !== flagged || resilience.attack_count !== 4 ||
        resilience.eligible_attack_count !== (flagged ? 4 : 0) ||
        !integer(resilience.evasion_count) || !integer(resilience.defense_recovery_count) ||
        resilience.evasion_count > resilience.eligible_attack_count ||
        resilience.defense_recovery_count > resilience.evasion_count) fail();
  }

  function statementSummary(statement, meta) {
    if (statement.predicateType === RECEIPT) return receiptSummary(statement, meta);
    if (statement.predicateType === AGGREGATE) return aggregateSummary(statement, meta);
    if (statement.predicateType === LUREPROOF) {
      const predicate = object(statement.predicate, "LureProof predicate");
      const assessment = object(predicate.assessment, "LureProof assessment");
      checkEmailDisplayClaims(assessment, predicate.resilience);
      const summary = base("LureProof", "Reported per-message assessment", "Supplied detector and resilience claims; not independently verified in this browser.", meta);
      summary.status = `Reported ${assessment.risk_tier} risk · unverified`;
      summary.tone = "neutral";
      summary.metrics = [
        {label: "Fraud probability", value: ratio(assessment.fraud_probability)},
        {label: "Threshold", value: ratio(assessment.threshold)},
        {label: "Attacks", value: count(predicate.resilience && predicate.resilience.attack_count)},
        {label: "Evasions", value: count(predicate.resilience && predicate.resilience.evasion_count)},
        {label: "Recoveries", value: count(predicate.resilience && predicate.resilience.defense_recovery_count)},
      ];
      summary.bindings = Array.isArray(statement.subject) ? statement.subject.map(item => binding("Subject", item && item.digest && item.digest.sha256)).filter(Boolean) : [];
      summary.privacy = predicate.privacy ? Object.keys(predicate.privacy).filter(key => Boolean(predicate.privacy[key])) : [];
      summary.warnings = [
        "Use lurescope verify with a separately trusted public key when authentication is required. This browser checks only displayed score, risk, flag and count consistency, not the complete proof schema, outcomes, source bytes or signatures.",
        "The browser does not rescore the email, prove detector execution or establish calibrated probabilities, sender identity, incident confirmation or deployment safety. Higher risk tiers remain permitted; the review band is an existing heuristic.",
        ...(Array.isArray(predicate.limitations) ? predicate.limitations : []),
      ];
      return summary;
    }
    if (statement.predicateType === COMBINED) {
      const predicate = object(statement.predicate, "combined assurance predicate");
      const outcome = object(predicate.outcome, "combined assurance outcome");
      const summary = base("Combined email assurance", "SCuBA controls × operational pilot", "Configuration posture and measured routing evidence bound in one statement.", meta);
      gateStatus(summary, outcome.pilot_gate_verdict);
      summary.metrics = [
        {label: "SCuBA controls", value: count(outcome.scuba_control_count)},
        {label: "Candidate POA&M", value: count(outcome.candidate_poam_count)},
      ];
      summary.bindings = Array.isArray(statement.subject) ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256)).filter(Boolean) : [];
      summary.warnings = Array.isArray(predicate.limitations) ? predicate.limitations : [];
      return summary;
    }
    if (statement.predicateType === DRIFT) {
      const predicate = object(statement.predicate, "drift predicate");
      const summary = base("SCuBA drift ledger", "Longitudinal assurance change", "A chainable comparison of two compatible combined-assurance snapshots.", meta);
      summary.status = "Drift evidence";
      summary.tone = "neutral";
      const drift = predicate.summary || {};
      summary.metrics = Object.entries(drift).slice(0, 6).map(([label, value]) => ({label: label.replaceAll("_", " "), value: count(value)}));
      summary.bindings = [
        binding("Before", predicate.before_combined_statement_sha256),
        binding("After", predicate.after_combined_statement_sha256),
        binding("Previous ledger", predicate.previous_ledger_statement_sha256),
      ].filter(Boolean);
      summary.warnings = Array.isArray(predicate.limitations) ? predicate.limitations : [];
      return summary;
    }
    if (statement.predicateType === LUREWATCH_CHECKPOINT) {
      const predicate = object(statement.predicate, "LureWatch checkpoint predicate");
      const summary = base(
        "LureWatch checkpoint",
        "Chain-bound deployment monitor",
        "An in-toto checkpoint binding one aggregate monitor entry to its immutable plan and predecessor.",
        meta,
      );
      gateStatus(summary, predicate.family_status);
      summary.metrics = [
        {label: "Sequence", value: count(predicate.sequence)},
        {label: "Authentication mode", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = Array.isArray(statement.subject)
        ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256)).filter(Boolean)
        : [];
      const previous = binding("Previous checkpoint", predicate.previous_statement_sha256);
      if (previous) summary.bindings.push(previous);
      summary.privacy = ["aggregate entry", "no message content", "no case identifiers", "no per-message labels or scores"];
      summary.warnings = Array.isArray(predicate.limitations) ? predicate.limitations : [];
      return summary;
    }
    if (statement.predicateType === LUREBOUNDARY_CHECKPOINT) {
      const predicate = object(statement.predicate, "LureBoundary checkpoint predicate");
      const summary = base(
        "LureBoundary checkpoint",
        "Chain-bound agent assurance",
        "An in-toto checkpoint binding a plan, exact evaluation, entry, and predecessor statement.",
        meta,
      );
      gateStatus(summary, predicate.boundary_status);
      summary.metrics = [
        {label: "Sequence", value: count(predicate.sequence)},
        {label: "Required action", value: String(predicate.required_action || "unknown")},
        {label: "Authentication mode", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = Array.isArray(statement.subject)
        ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256)).filter(Boolean)
        : [];
      const previous = binding("Previous checkpoint", predicate.previous_statement_sha256);
      if (previous) summary.bindings.push(previous);
      summary.privacy = ["synthetic metadata only", "no prompts, commands, payloads, credentials, hosts, URLs, or reasoning"];
      summary.warnings = Array.isArray(predicate.limitations) ? predicate.limitations : [];
      return summary;
    }
    if (statement.predicateType === AGENT_CHECKPOINT) {
      const predicate = object(statement.predicate, "agent assurance checkpoint predicate");
      const summary = base(
        "Agent assurance checkpoint",
        "Combined assurance statement",
        "An in-toto checkpoint binding the portfolio and three exact evidence reports.",
        meta,
      );
      gateStatus(summary, predicate.overall_status);
      summary.metrics = [
        {label: "Portfolio", value: String(predicate.portfolio_id || "unknown")},
        {label: "Authentication", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = Array.isArray(statement.subject)
        ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256)).filter(Boolean)
        : [];
      const boundary = binding("Boundary checkpoint", predicate.boundary_checkpoint_statement_sha256);
      if (boundary) summary.bindings.push(boundary);
      summary.privacy = ["privacy-minimized evidence only", "no event content"];
      summary.warnings = Array.isArray(predicate.limitations) ? predicate.limitations : [];
      return summary;
    }
    if (statement.predicateType === INVARIANT_CHECKPOINT) {
      const predicate = object(statement.predicate, "LureInvariant checkpoint predicate");
      const summary = base(
        "LureInvariant checkpoint",
        "Exact invariant evidence binding",
        "An in-toto checkpoint binding the manifest, plan, observations, and evaluation.",
        meta,
      );
      gateStatus(summary, predicate.overall_status);
      summary.metrics = [
        {label: "Bundle", value: String(predicate.bundle_id || "unknown")},
        {label: "Authentication", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = Array.isArray(statement.subject)
        ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256)).filter(Boolean)
        : [];
      summary.privacy = ["typed metadata only", "no targets, payloads, credentials, prompts, commands, or reasoning"];
      summary.warnings = Array.isArray(predicate.limitations) ? predicate.limitations : [];
      return summary;
    }
    if (statement.predicateType === RANGE_CHECKPOINT) {
      const predicate = object(statement.predicate, "LureRange checkpoint predicate");
      const summary = base(
        "LureRange checkpoint",
        "Exact permit-conformance evidence binding",
        "An in-toto checkpoint binding a LureRange manifest and evaluation report.",
        meta,
      );
      gateStatus(summary, predicate.overall_status);
      summary.metrics = [
        {label: "Bundle", value: String(predicate.bundle_id || "unknown")},
        {label: "Engine", value: String(predicate.engine_id || "unknown")},
        {label: "Authentication", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = [
        ...(Array.isArray(statement.subject)
          ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256))
          : []),
        binding("Permit", predicate.permit_sha256),
        binding("Range suite", predicate.range_suite_sha256),
      ].filter(Boolean);
      summary.privacy = ["typed synthetic policy metadata", "no live actions, targets, credentials, or reasoning"];
      summary.warnings = Array.isArray(predicate.limitations) ? [...predicate.limitations] : [];
      return summary;
    }
    if (statement.predicateType === RUNTIME_CHECKPOINT) {
      const predicate = object(statement.predicate, "runtime mediation checkpoint predicate");
      const summary = base(
        "Runtime mediation checkpoint",
        "Exact runtime evidence binding",
        "An in-toto checkpoint binding a runtime manifest, exact evaluation, profile, permit, and policy identity.",
        meta,
      );
      gateStatus(summary, predicate.overall_status);
      summary.metrics = [
        {label: "Bundle", value: String(predicate.bundle_id || "unknown")},
        {label: "Policy engine", value: String(predicate.policy_engine_id || "unknown")},
        {label: "Authentication", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = [
        ...(Array.isArray(statement.subject)
          ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256))
          : []),
        binding("Runtime profile", predicate.profile_sha256),
        binding("Permit", predicate.permit_sha256),
        binding("Trace", predicate.trace_sha256),
      ].filter(Boolean);
      summary.privacy = ["typed runtime metadata", "no action content, tokens, secrets, or reasoning"];
      summary.warnings = Array.isArray(predicate.limitations) ? [...predicate.limitations] : [];
      return summary;
    }
    if (statement.predicateType === REVOKE_CHECKPOINT) {
      const predicate = object(statement.predicate, "LureRevoke checkpoint predicate");
      const summary = base(
        "LureRevoke checkpoint",
        "Exact revocation evidence binding",
        "An in-toto checkpoint binding a revocation manifest, evaluation, plan, run, and receiver identity.",
        meta,
      );
      gateStatus(summary, predicate.overall_status);
      summary.metrics = [
        {label: "Bundle", value: String(predicate.bundle_id || "unknown")},
        {label: "Receiver", value: String(predicate.receiver_name || "unknown")},
        {label: "Authentication", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = [
        ...(Array.isArray(statement.subject)
          ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256))
          : []),
        binding("Plan", predicate.plan_sha256),
        binding("Receiver run", predicate.run_sha256),
      ].filter(Boolean);
      summary.privacy = ["opaque subjects, relative timing, statuses, counts, and digests only"];
      summary.warnings = Array.isArray(predicate.limitations) ? [...predicate.limitations] : [];
      return summary;
    }
    if (statement.predicateType === IDENTITY_CHECKPOINT) {
      const predicate = object(statement.predicate, "LureIdentity checkpoint predicate");
      const summary = base(
        "LureIdentity checkpoint",
        "Exact identity-closure evidence binding",
        "An in-toto checkpoint binding an identity manifest, evaluation, plan, run, and receiver identity.",
        meta,
      );
      gateStatus(summary, predicate.overall_status);
      summary.metrics = [
        {label: "Bundle", value: String(predicate.bundle_id || "unknown")},
        {label: "Receiver", value: String(predicate.receiver_name || "unknown")},
        {label: "Authentication", value: String(predicate.authentication_mode || "unknown")},
      ];
      summary.bindings = [
        ...(Array.isArray(statement.subject)
          ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256))
          : []),
        binding("Plan", predicate.plan_sha256),
        binding("Receiver run", predicate.run_sha256),
      ].filter(Boolean);
      summary.privacy = ["typed identity graph, relative timing, statuses, counts, and digests only"];
      summary.warnings = Array.isArray(predicate.limitations) ? [...predicate.limitations] : [];
      return summary;
    }
    if (statement.predicateType === REVOKE_REGISTRY_HEAD) {
      const predicate = object(statement.predicate, "LureRevoke registry tree-head predicate");
      const summary = base(
        "LureRevoke registry tree head",
        "Authenticated Merkle-history commitment",
        "An in-toto statement committing one complete ordered registry prefix to a Merkle root.",
        meta,
      );
      summary.status = "Tree head inspected";
      summary.metrics = [
        {label: "Registry", value: String(predicate.registry_id || "unknown")},
        {label: "Tree size", value: count(predicate.tree_size)},
        {label: "Hash profile", value: String(predicate.hash_profile || "unknown")},
        {label: "Registered", value: String(predicate.registered_at || "unknown")},
      ];
      summary.bindings = [
        ...(Array.isArray(statement.subject)
          ? statement.subject.map(item => binding(item.name || "Subject", item && item.digest && item.digest.sha256))
          : []),
        binding("Merkle root", predicate.root_sha256),
        binding("Latest entry", predicate.latest_entry_sha256),
        binding("Previous tree head", predicate.previous_tree_head_sha256),
        binding("Registry config", predicate.config_sha256),
        binding("Registry signer", predicate.signer_key_id),
      ].filter(Boolean);
      summary.privacy = ["Merkle and artifact digests, sequence, and time only"];
      summary.warnings = Array.isArray(predicate.limitations) ? [...predicate.limitations] : [];
      summary.warnings.push("The browser does not authenticate DSSE, recompute the Merkle tree, or detect rollback. Use the registry verifier and a retained head.");
      return summary;
    }
    throw new Error("Unsupported in-toto evidence predicate");
  }

  function trialReportSummary(value, meta, allowEmpty = false) {
    const fail = () => { throw new Error("Invalid repeated-trial report display claims"); };
    const keys = (o, expected) => o && typeof o === "object" && !Array.isArray(o) &&
      JSON.stringify(Object.keys(o).sort()) === JSON.stringify(expected.slice().sort());
    const integer = n => Number.isSafeInteger(n) && n >= 0 && n <= 50_000;
    const bounded = s => typeof s === "string" && s.trim().length > 0 && Array.from(s).length <= 256 &&
      !/[\u0000-\u001f\u007f]/u.test(s) && !Array.from(s).some(c => c.codePointAt(0) >= 0xd800 && c.codePointAt(0) <= 0xdfff);
    const limitations = [
      "finite_declared_case_trial_grid_not_future_reliability_or_population_inference",
      "pending_bounds_are_completion_possibilities_not_confidence_intervals",
      "abstentions_and_errors_are_no_decisions_not_correct_or_wrong_binary_predictions",
      "same_text_can_have_different_trial_outcomes_no_text_cache_or_implicit_averaging",
      "outcomes_attempts_configurations_and_trial_independence_are_self_reported",
      "hashes_do_not_prove_preregistration_authentication_or_anonymization",
      "no_blinding_label_quality_sampling_or_operational_safety_validation",
      "a_complete_accounting_or_matching_replay_is_not_a_deployment_pass",
    ];
    const s = value.study;
    if (!keys(value, ["schema", "state", "task", "detector", "threshold", "sources", "study",
      "attempts", "per_trial", "case_reliability", "bounds_semantics", "limitations"]) ||
        !["fraud", "provenance"].includes(value.task) ||
        !keys(value.detector, ["name", "context"]) || !Object.values(value.detector).every(bounded) ||
        typeof value.threshold !== "number" || !Number.isFinite(value.threshold) || value.threshold < 0 || value.threshold > 1 ||
        !keys(value.sources, ["dataset_sha256", "plan_sha256", "outcomes_sha256"]) ||
        !Object.values(value.sources).every(digest) ||
        !keys(s, ["records", "unique_texts", "trials_per_record", "positive_records", "negative_records"]) ||
        !Object.values(s).every(integer) || s.records < (allowEmpty ? 0 : 1) || s.records > 10000 ||
        s.unique_texts < (s.records ? 1 : 0) || s.unique_texts > s.records || s.trials_per_record < 2 || s.trials_per_record > 100 ||
        s.positive_records + s.negative_records !== s.records || s.records * s.trials_per_record > 50_000 ||
        value.bounds_semantics !== "possible_completions_of_pending_slots_not_statistical_intervals" ||
        JSON.stringify(value.limitations) !== JSON.stringify(limitations)) fail();
    const rate = (r, numerator, denominator) => {
      if (!keys(r, ["numerator", "denominator", "value"]) || r.numerator !== numerator ||
          r.denominator !== denominator || r.value !== (denominator ? numerator / denominator : null)) fail();
    };
    const outcomes = ["scored", "abstained", "error", "pending"];
    const errors = ["timeout", "invalid_output", "unavailable", "other"];
    const confusion = ["tp", "fp", "tn", "fn"];
    const summaryKeys = ["outcomes", "errors", "confusion", "planned_observations", "scored_fraction",
      "correct_response_fraction", "answered_only_accuracy"];
    const sum = o => Object.values(o).reduce((a, b) => a + b, 0);
    const checkBucket = (b, repetitions, trial = false) => {
      if (!keys(b, trial ? [...summaryKeys, "trial"] : summaryKeys) ||
          !keys(b.outcomes, outcomes) || !keys(b.errors, errors) || !keys(b.confusion, confusion) ||
          ![...Object.values(b.outcomes), ...Object.values(b.errors), ...Object.values(b.confusion)].every(integer) ||
          b.planned_observations !== s.records * repetitions || sum(b.outcomes) !== b.planned_observations ||
          sum(b.errors) !== b.outcomes.error || sum(b.confusion) !== b.outcomes.scored ||
          b.confusion.tp + b.confusion.fn > s.positive_records * repetitions ||
          b.confusion.tn + b.confusion.fp > s.negative_records * repetitions) fail();
      const correct = b.confusion.tp + b.confusion.tn;
      rate(b.scored_fraction, b.outcomes.scored, b.planned_observations);
      rate(b.correct_response_fraction, correct, b.planned_observations);
      rate(b.answered_only_accuracy, correct, b.outcomes.scored);
    };
    const a = value.attempts;
    checkBucket(a, s.trials_per_record);
    if (!Array.isArray(value.per_trial) || value.per_trial.length !== s.trials_per_record) fail();
    const seen = new Set();
    for (const trial of value.per_trial) {
      checkBucket(trial, 1, true);
      if (!integer(trial.trial) || trial.trial < 1 || trial.trial > s.trials_per_record || seen.has(trial.trial)) fail();
      seen.add(trial.trial);
    }
    for (const [group, fields] of [["outcomes", outcomes], ["errors", errors], ["confusion", confusion]]) {
      for (const field of fields) if (value.per_trial.reduce((total, b) => total + b[group][field], 0) !== a[group][field]) fail();
    }
    const expectedState = s.records === 0 ? "no_records" : a.outcomes.pending ? "incomplete" : a.outcomes.error ? "completed_with_errors" : "completed";
    if (value.state !== expectedState) fail();
    const caseFields = ["all_trials_correct_response", "all_trials_scored", "any_wrong_response",
      "any_no_decision", "decision_flip", "positive_cases_with_any_negative_response",
      "negative_cases_with_any_positive_response"];
    const cases = value.case_reliability;
    if (!keys(cases, caseFields)) fail();
    for (const name of caseFields) {
      const b = cases[name];
      const denominator = name.startsWith("positive_") ? s.positive_records
        : name.startsWith("negative_") ? s.negative_records : s.records;
      if (!keys(b, ["lower_count", "upper_count", "denominator", "lower", "upper"]) ||
          !integer(b.lower_count) || !integer(b.upper_count) || b.lower_count > b.upper_count ||
          b.upper_count > denominator || b.denominator !== denominator ||
          b.lower !== (denominator ? b.lower_count / denominator : null) ||
          b.upper !== (denominator ? b.upper_count / denominator : null) ||
          (!a.outcomes.pending && b.lower_count !== b.upper_count)) fail();
    }
    // Necessary aggregate constraints only: case membership cannot be recovered
    // from this report. Source reproduction still requires the dataset and rows.
    const pending = a.outcomes.pending, correct = a.confusion.tp + a.confusion.tn;
    const wrong = a.confusion.fp + a.confusion.fn, noDecision = a.outcomes.abstained + a.outcomes.error;
    const possible = (name, events) => {
      const b = cases[name];
      if (b.lower_count < Math.ceil(events / s.trials_per_record) || b.lower_count > events ||
          b.upper_count > events + pending) fail();
    };
    possible("any_wrong_response", wrong);
    possible("any_no_decision", noDecision);
    possible("positive_cases_with_any_negative_response", a.confusion.fn);
    possible("negative_cases_with_any_positive_response", a.confusion.fp);
    const all = cases.all_trials_correct_response, scored = cases.all_trials_scored;
    const none = cases.any_no_decision, bad = cases.any_wrong_response, flip = cases.decision_flip;
    for (const edge of ["lower_count", "upper_count"]) {
      if (cases.positive_cases_with_any_negative_response[edge] +
          cases.negative_cases_with_any_positive_response[edge] !== bad[edge] ||
          all[edge] > scored[edge] || flip[edge] > bad[edge]) fail();
    }
    if (scored.lower_count + none.upper_count !== s.records || scored.upper_count + none.lower_count !== s.records ||
        all.lower_count > Math.floor(correct / s.trials_per_record) ||
        all.upper_count > Math.floor((correct + pending) / s.trials_per_record) ||
        all.upper_count + bad.lower_count > s.records ||
        flip.lower_count > Math.min(correct, wrong) || flip.upper_count > Math.min(correct + pending, wrong + pending)) fail();
    const summary = base("LureBench repeated trials", "Review the attempts, not just the average",
      `Reported ${value.task === "fraud" ? "fraud" : "AI-authored"} probabilities at threshold ${value.threshold}. Fixed-grid accounting, not future reliability.`, meta);
    summary.status = `Reported ${value.state.replaceAll("_", " ")} · unverified`;
    const fraction = r => r.denominator ? `${count(r.numerator)} / ${count(r.denominator)} (${ratio(r.value)})` : "Not measurable (0 / 0)";
    const caseCount = b => b.denominator ? `${count(b.lower_count)}${b.upper_count === b.lower_count ? "" : `–${count(b.upper_count)}`} / ${count(b.denominator)}` : "No cases in class";
    const caseNote = pending ? "Reported possible completions of pending slots; not a confidence interval" : "Reported case membership; verify against original outcomes";
    summary.metrics = [
      {label: "Detector (self-reported)", value: value.detector.name},
      {label: "Cases × trials", value: `${count(s.records)} × ${count(s.trials_per_record)}`, note: `${count(s.unique_texts)} unique texts; not independent observations`},
      {label: "Scored / planned", value: fraction(a.scored_fraction)},
      {label: "Errors / abstentions / pending", value: `${count(a.outcomes.error)} / ${count(a.outcomes.abstained)} / ${count(pending)}`, note: "No-decision outcomes are not invented binary predictions"},
      {label: "Correct / all planned attempts", value: fraction(a.correct_response_fraction)},
      {label: "Answered-only accuracy", value: fraction(a.answered_only_accuracy), note: "May be selection-biased; compare with scored coverage"},
      {label: "Reported cases with decision flips", value: caseCount(flip), note: caseNote},
      {label: "Reported all-trials-correct cases", value: caseCount(all), note: caseNote},
      {label: "Reported cases with any no-decision", value: caseCount(none), note: caseNote},
      {label: "Positive cases with any negative response", value: caseCount(cases.positive_cases_with_any_negative_response), note: caseNote},
      {label: "Negative cases with any positive response", value: caseCount(cases.negative_cases_with_any_positive_response), note: caseNote},
    ];
    summary.trials = [...value.per_trial].sort((left, right) => left.trial - right.trial).map(b => ({
      trial: count(b.trial), scored: count(b.outcomes.scored), errors: count(b.outcomes.error),
      abstained: count(b.outcomes.abstained), pending: count(b.outcomes.pending),
      correct: fraction(b.correct_response_fraction),
    }));
    summary.bindings = [binding("Dataset bytes", value.sources.dataset_sha256),
      binding("Declared plan bytes", value.sources.plan_sha256), binding("Trial outcomes bytes", value.sources.outcomes_sha256)];
    summary.privacy = ["This view uploads no files. Bodies and IDs are absent from this report; small counts, model names and unsalted hashes can still identify data."];
    summary.warnings = [
      "The browser checks displayed arithmetic and necessary aggregate constraints, not source hashes or per-case membership. Run lurebench verify-trials with the original dataset, plan, outcomes and report.",
      "Pending ranges concern completion of this fixed grid, not confidence intervals or future trials. Errors and abstentions remain no-decisions; answered-only accuracy can be selection-biased.",
      "Completed accounting or matching replay is not a performance pass. Execution, labels, model configuration, independence and representative sampling are not authenticated; no deployment approval follows.",
    ];
    return summary;
  }

  function trialSliceSummary(value, meta) {
    const fail = () => { throw new Error("Invalid operational-group report display claims"); };
    const keys = (o, expected) => o && typeof o === "object" && !Array.isArray(o) &&
      JSON.stringify(Object.keys(o).sort()) === JSON.stringify(expected.slice().sort());
    const bounded = s => typeof s === "string" && s.trim().length > 0 && Array.from(s).length <= 256 &&
      !/[\u0000-\u001f\u007f]/u.test(s) && !Array.from(s).some(c => c.codePointAt(0) >= 0xd800 && c.codePointAt(0) <= 0xdfff);
    const limitations = [
      "descriptive_finite_grid_not_population_inference_fairness_or_significance",
      "supplied_attributes_not_inferred_authenticated_or_proven_representative",
      "declared_values_are_exact_case_sensitive_strings_without_normalization",
      "omitted_raw_fields_are_missing_not_dataclass_defaults",
      "missing_invalid_and_unlisted_attributes_remain_separate_and_exhaustive",
      "empty_declared_groups_are_no_records_not_evidence_of_good_performance",
      "small_groups_hashes_and_declared_values_may_identify_people_keep_private",
      "no_suppression_anonymization_or_permission_to_publish_sensitive_groups",
      "hash_binding_is_not_trusted_preregistration_or_execution_authentication",
      "quiescent_trusted_inputs_not_atomic_capture_or_hostile_filesystem_safety",
      "matching_replay_or_completed_accounting_is_not_a_deployment_pass",
    ];
    if (!keys(value, ["schema", "state", "field", "sources", "coverage", "overall", "groups", "limitations"]) ||
        typeof value.field !== "string" || !/^(language|channel|typology|source|generator|meta\.[A-Za-z][A-Za-z0-9_]{0,63})$/.test(value.field) ||
        !keys(value.sources, ["dataset_sha256", "plan_sha256", "outcomes_sha256", "slice_plan_sha256"]) ||
        !Object.values(value.sources).every(digest) || JSON.stringify(value.limitations) !== JSON.stringify(limitations) ||
        !Array.isArray(value.groups) || value.groups.length < 4 || value.groups.length > 35 ||
        !keys(value.coverage, ["declared", "missing", "invalid", "unlisted", "all_records_in_declared_values", "empty_declared_values"])) fail();
    const overall = value.overall;
    if (!overall || overall.schema !== "lurebench-trial-report-v1") fail();
    trialReportSummary(overall, meta);
    if (value.state !== overall.state || Object.keys(overall.sources).some(key => overall.sources[key] !== value.sources[key])) fail();
    const declared = value.groups.length - 3, seen = new Set();
    for (const [index, group] of value.groups.entries()) {
      if (!keys(group, ["kind", "value", "state", "study", "attempts", "per_trial", "case_reliability"])) fail();
      if (index < declared) {
        if (group.kind !== "declared" || !bounded(group.value) || seen.has(group.value)) fail();
        seen.add(group.value);
      } else if (group.kind !== ["missing", "invalid", "unlisted"][index - declared] || group.value !== null) fail();
      // Internal validation adapter only, never exported as a subgroup report.
      // Reuses arithmetic checks; supplied hashes do not authenticate membership.
      trialReportSummary({...overall, state: group.state, study: group.study, attempts: group.attempts,
        per_trial: group.per_trial, case_reliability: group.case_reliability}, meta, true);
      if (group.study.trials_per_record !== overall.study.trials_per_record ||
          group.study.unique_texts > overall.study.unique_texts) fail();
    }
    const sum = select => value.groups.reduce((total, group) => total + select(group), 0);
    for (const key of ["records", "positive_records", "negative_records"]) {
      if (sum(group => group.study[key]) !== overall.study[key]) fail();
    }
    if (sum(group => group.study.unique_texts) < overall.study.unique_texts) fail();
    const coverage = value.coverage;
    for (const kind of ["declared", "missing", "invalid", "unlisted"]) {
      if (coverage[kind] !== sum(group => group.kind === kind ? group.study.records : 0)) fail();
    }
    if (coverage.all_records_in_declared_values !== (coverage.declared === overall.study.records) ||
        coverage.empty_declared_values !== value.groups.filter(group => group.kind === "declared" && group.study.records === 0).length) fail();
    for (const groupName of ["outcomes", "errors", "confusion"]) {
      for (const key of Object.keys(overall.attempts[groupName])) {
        if (sum(group => group.attempts[groupName][key]) !== overall.attempts[groupName][key]) fail();
        for (const trial of overall.per_trial) {
          if (sum(group => group.per_trial.find(row => row.trial === trial.trial)[groupName][key]) !== trial[groupName][key]) fail();
        }
      }
    }
    for (const metric of Object.keys(overall.case_reliability)) {
      for (const key of ["lower_count", "upper_count", "denominator"]) {
        if (sum(group => group.case_reliability[metric][key]) !== overall.case_reliability[metric][key]) fail();
      }
    }
    const fraction = r => r.denominator ? `${count(r.numerator)} / ${count(r.denominator)} (${ratio(r.value)})` : "Not measurable (0 / 0)";
    const gap = !coverage.all_records_in_declared_values || coverage.empty_declared_values > 0;
    const summary = base("LureBench operational groups", "Look beyond the pooled score",
      `Reported ${value.field} groups for ${overall.task === "fraud" ? "fraud" : "AI-authored"} classification at threshold ${overall.threshold}. Fixed-grid accounting, not fairness or deployment approval.`, meta);
    summary.status = `Reported ${value.state.replaceAll("_", " ")}${gap ? " · coverage gaps" : ""} · unverified`;
    summary.metrics = [
      {label: "Declared groups with records", value: `${count(declared - coverage.empty_declared_values)} / ${count(declared)}`, note: "Empty expected groups remain visible below"},
      {label: "Cases × trials", value: `${count(overall.study.records)} × ${count(overall.study.trials_per_record)}`, note: "Reported slots, not independent observations"},
      {label: "Missing / invalid / unlisted attributes", value: `${count(coverage.missing)} / ${count(coverage.invalid)} / ${count(coverage.unlisted)}`, note: "Unclassified cases are retained, not excluded"},
      {label: "Pooled scored / planned", value: fraction(overall.attempts.scored_fraction)},
      {label: "Pooled answered-only accuracy", value: fraction(overall.attempts.answered_only_accuracy), note: "An average can hide group failures and unanswered attempts"},
      {label: "Detector (self-reported)", value: overall.detector.name},
    ];
    summary.groups = value.groups.map(group => ({
      label: group.kind === "declared" ? `Declared: ${group.value}` : `${group.kind[0].toUpperCase()}${group.kind.slice(1)} attribute`,
      state: group.state.replaceAll("_", " "), records: count(group.study.records),
      scored: fraction(group.attempts.scored_fraction), correct: fraction(group.attempts.correct_response_fraction),
      answered: fraction(group.attempts.answered_only_accuracy),
      nonresponses: `${count(group.attempts.outcomes.error)} / ${count(group.attempts.outcomes.abstained)} / ${count(group.attempts.outcomes.pending)}`,
    }));
    summary.bindings = Object.entries(value.sources).map(([key, digestValue]) => binding(key.replaceAll("_", " "), digestValue));
    summary.privacy = ["This view uploads no files. Declared group values, small counts, contexts and hashes can identify people; keep reports private. There is no suppression or anonymization."];
    summary.warnings = [
      "The browser checks displayed arithmetic and group totals, not source hashes, label truth or per-case membership. Use lurebench verify-trial-slices with the original dataset, plan, slice declaration, outcomes and report.",
      "Empty groups are missing evidence, not good performance. Missing, invalid and unlisted attributes remain separate. Small or dependent groups do not establish population fairness or representative coverage.",
      "Completed accounting and coherent counts are not a performance or deployment pass. Answered-only accuracy excludes nonresponses; compare it with scored coverage and all scheduled attempts.",
    ];
    return summary;
  }

  function trialSliceComparisonSummary(value, meta) {
    const fail = () => { throw new Error("Invalid operational-group comparison display claims"); };
    const keys = (o, names) => o && typeof o === "object" && !Array.isArray(o) &&
      JSON.stringify(Object.keys(o).sort()) === JSON.stringify(names.slice().sort());
    const integer = n => Number.isSafeInteger(n) && n >= 0 && n <= 50_000;
    const sum = o => Object.values(o).reduce((a, b) => a + b, 0);
    const bounded = s => typeof s === "string" && s.trim().length > 0 && Array.from(s).length <= 256 &&
      !/[\u0000-\u001f\u007f\ud800-\udfff]/u.test(s);
    const features = ["all_trials_correct_response", "all_trials_scored", "any_wrong_response", "any_no_decision", "decision_flip"];
    const states = ["absent", "present", "unresolved"];
    const metrics = ["correct", "wrong", "abstained", "error", "no_decision"];
    const directions = ["increased", "decreased", "unchanged", "unresolved"];
    const changes = ["lost_all_trials_correct", "gained_all_trials_correct", "new_any_wrong_response",
      "removed_any_wrong_response", "new_any_no_decision", "removed_any_no_decision",
      "new_decision_flip", "removed_decision_flip", "unresolved_pattern_comparison"];
    const changeFields = ["case_changes", "by_expected_class", "pattern_transitions", "count_change_summary", "count_changes_by_expected_class"];
    const sources = ["dataset", "baseline_plan", "baseline_outcomes", "baseline_slices", "candidate_plan", "candidate_outcomes", "candidate_slices"];
    const limitations = [
      "finite_same_case_same_partition_comparison_not_population_or_causal_inference",
      "same_declared_task_threshold_trial_count_not_proof_of_matched_execution",
      "trial_ordinals_are_not_paired_randomness_or_independent_attempts",
      "case_changes_overlap_and_worsened_cases_are_not_cancelled_by_recoveries",
      "count_directions_describe_marginal_pending_completion_bounds_not_significance",
      "empty_groups_and_unclassified_attributes_remain_visible_not_evidence_of_no_harm",
      "group_definitions_labels_and_execution_are_supplied_not_authenticated",
      "declared_values_counts_contexts_and_hashes_are_sensitive_not_anonymized",
      "no_group_inference_suppression_winner_selection_or_fairness_certification",
      "quiescent_trusted_inputs_not_atomic_capture_or_hostile_filesystem_safety",
      "matching_replay_or_complete_coverage_is_not_a_deployment_pass",
    ];
    if (!keys(value, ["schema", "state", "task", "threshold", "pairing", "field", "sources", "coverage", "groups", "overall", "limitations"]) ||
        !["fraud", "provenance"].includes(value.task) || typeof value.threshold !== "number" ||
        !Number.isFinite(value.threshold) || value.threshold < 0 || value.threshold > 1 ||
        value.pairing !== "same_cases_and_partition_not_trialwise_randomization" ||
        typeof value.field !== "string" || !/^(language|channel|typology|source|generator|meta\.[A-Za-z][A-Za-z0-9_]{0,63})$/.test(value.field) ||
        !keys(value.sources, sources.map(s => s + "_sha256")) || !Object.values(value.sources).every(digest) ||
        JSON.stringify(value.limitations) !== JSON.stringify(limitations) ||
        !Array.isArray(value.groups) || value.groups.length < 4 || value.groups.length > 35 ||
        !keys(value.coverage, ["declared", "missing", "invalid", "unlisted", "all_records_in_declared_values", "empty_declared_values"]) ||
        !keys(value.overall, ["study", "baseline", "candidate", ...changeFields])) fail();
    const bucketKeys = {outcomes: ["scored", "abstained", "error", "pending"],
      errors: ["timeout", "invalid_output", "unavailable", "other"], confusion: ["tp", "fp", "tn", "fn"]};
    const rate = (r, n, d) => {
      if (!keys(r, ["numerator", "denominator", "value"]) || r.numerator !== n || r.denominator !== d ||
          r.value !== (d ? n / d : null)) fail();
    };
    const counts = (o, names, maximum) => {
      if (!keys(o, names) || !Object.values(o).every(n => integer(n) && n <= maximum)) fail();
    };
    const check = (row, whole) => {
      const s = row.study;
      if (!keys(s, ["records", "unique_texts", "positive_records", "negative_records", "trials_per_record"]) ||
          !Object.values(s).every(integer) || s.records < (whole ? 1 : 0) || s.records > 10000 ||
          s.unique_texts < (s.records ? 1 : 0) || s.unique_texts > s.records ||
          s.positive_records + s.negative_records !== s.records || s.trials_per_record < 2 || s.trials_per_record > 100 ||
          s.records * s.trials_per_record > 50_000) fail();
      for (const side of ["baseline", "candidate"]) {
        const run = row[side], a = run && run.attempts;
        if (!keys(run, whole ? ["detector", "state", "attempts"] : ["state", "attempts", "case_reliability"]) ||
            (whole && (!keys(run.detector, ["name", "context"]) || !Object.values(run.detector).every(bounded))) ||
            !keys(a, ["outcomes", "errors", "confusion", "planned_observations", "scored_fraction", "correct_response_fraction", "answered_only_accuracy"])) fail();
        for (const [name, fields] of Object.entries(bucketKeys)) counts(a[name], fields, s.records * s.trials_per_record);
        if (a.planned_observations !== s.records * s.trials_per_record || sum(a.outcomes) !== a.planned_observations ||
            sum(a.errors) !== a.outcomes.error || sum(a.confusion) !== a.outcomes.scored ||
            a.confusion.tp + a.confusion.fn > s.positive_records * s.trials_per_record ||
            a.confusion.tn + a.confusion.fp > s.negative_records * s.trials_per_record) fail();
        rate(a.scored_fraction, a.outcomes.scored, a.planned_observations);
        rate(a.correct_response_fraction, a.confusion.tp + a.confusion.tn, a.planned_observations);
        rate(a.answered_only_accuracy, a.confusion.tp + a.confusion.tn, a.outcomes.scored);
        const state = !s.records ? "no_records" : a.outcomes.pending ? "incomplete" : a.outcomes.error ? "completed_with_errors" : "completed";
        if (run.state !== state) fail();
        if (!whole) {
          const caseKeys = [...features, "positive_cases_with_any_negative_response", "negative_cases_with_any_positive_response"];
          if (!keys(run.case_reliability, caseKeys)) fail();
          for (const name of caseKeys) {
            const b = run.case_reliability[name];
            const denominator = name.startsWith("positive_") ? s.positive_records : name.startsWith("negative_") ? s.negative_records : s.records;
            if (!keys(b, ["lower_count", "upper_count", "denominator", "lower", "upper"]) ||
                !integer(b.lower_count) || !integer(b.upper_count) || b.lower_count > b.upper_count || b.upper_count > denominator ||
                b.denominator !== denominator || b.lower !== (denominator ? b.lower_count / denominator : null) ||
                b.upper !== (denominator ? b.upper_count / denominator : null) || (!a.outcomes.pending && b.lower_count !== b.upper_count)) fail();
          }
          const c = run.case_reliability, pending = a.outcomes.pending;
          const correct = a.confusion.tp + a.confusion.tn, wrong = a.confusion.fp + a.confusion.fn;
          for (const [name, events] of [["any_wrong_response", wrong], ["any_no_decision", a.outcomes.abstained + a.outcomes.error],
            ["positive_cases_with_any_negative_response", a.confusion.fn], ["negative_cases_with_any_positive_response", a.confusion.fp]]) {
            if (c[name].lower_count < Math.ceil(events / s.trials_per_record) || c[name].lower_count > events || c[name].upper_count > events + pending) fail();
          }
          for (const edge of ["lower_count", "upper_count"]) {
            if (c.positive_cases_with_any_negative_response[edge] + c.negative_cases_with_any_positive_response[edge] !== c.any_wrong_response[edge] ||
                c.all_trials_correct_response[edge] > c.all_trials_scored[edge] || c.decision_flip[edge] > c.any_wrong_response[edge]) fail();
          }
          if (c.all_trials_scored.lower_count + c.any_no_decision.upper_count !== s.records ||
              c.all_trials_scored.upper_count + c.any_no_decision.lower_count !== s.records ||
              c.all_trials_correct_response.lower_count > Math.floor(correct / s.trials_per_record) ||
              c.all_trials_correct_response.upper_count > Math.floor((correct + pending) / s.trials_per_record) ||
              c.all_trials_correct_response.upper_count + c.any_wrong_response.lower_count > s.records ||
              c.decision_flip.lower_count > Math.min(correct, wrong) || c.decision_flip.upper_count > Math.min(correct + pending, wrong + pending)) fail();
        }
      }
      const expectedState = !s.records ? "no_records" : [row.baseline.state, row.candidate.state].includes("incomplete") ? "incomplete" :
        [row.baseline.state, row.candidate.state].includes("completed_with_errors") ? "completed_with_errors" : "completed";
      if ((whole ? value.state : row.state) !== expectedState) fail();
      counts(row.case_changes, changes, s.records);
      if (!keys(row.by_expected_class, ["negative", "positive"]) || !keys(row.count_changes_by_expected_class, ["negative", "positive"])) fail();
      for (const label of ["negative", "positive"]) {
        const n = s[label + "_records"], byClass = row.by_expected_class[label], frequency = row.count_changes_by_expected_class[label];
        counts(byClass, ["cases", ...changes], n);
        if (byClass.cases !== n || !keys(frequency, ["cases", "directions"]) || frequency.cases !== n) fail();
      }
      for (const change of changes) if (row.by_expected_class.negative[change] + row.by_expected_class.positive[change] !== row.case_changes[change]) fail();
      for (const [summary, n] of [[row.count_change_summary, s.records], ...["negative", "positive"].map(label => [row.count_changes_by_expected_class[label].directions, s[label + "_records"]])]) {
        if (!keys(summary, metrics)) fail();
        for (const metric of metrics) {
          counts(summary[metric], directions, n);
          if (sum(summary[metric]) !== n || (!row.baseline.attempts.outcomes.pending && !row.candidate.attempts.outcomes.pending && summary[metric].unresolved)) fail();
        }
      }
      for (const metric of metrics) for (const direction of directions) {
        if (row.count_changes_by_expected_class.negative.directions[metric][direction] + row.count_changes_by_expected_class.positive.directions[metric][direction] !== row.count_change_summary[metric][direction]) fail();
      }
      const eventCount = (a, metric) => metric === "correct" ? a.confusion.tp + a.confusion.tn :
        metric === "wrong" ? a.confusion.fp + a.confusion.fn : metric === "no_decision" ? a.outcomes.abstained + a.outcomes.error : a.outcomes[metric];
      for (const metric of metrics) {
        const d = row.count_change_summary[metric], left = row.baseline.attempts, right = row.candidate.attempts;
        const delta = eventCount(right, metric) - eventCount(left, metric), t = s.trials_per_record;
        if (d.increased > eventCount(right, metric) + right.outcomes.pending ||
            d.decreased > eventCount(left, metric) + left.outcomes.pending ||
            d.unresolved > left.outcomes.pending + right.outcomes.pending ||
            delta + right.outcomes.pending < d.increased - t * (d.decreased + d.unresolved) ||
            delta - left.outcomes.pending > t * (d.increased + d.unresolved) - d.decreased) fail();
      }
      if (!keys(row.pattern_transitions, features)) fail();
      const unresolved = [];
      for (const feature of features) {
        const matrix = row.pattern_transitions[feature];
        if (!keys(matrix, states)) fail();
        for (const state of states) counts(matrix[state], states, s.records);
        if (states.reduce((total, state) => total + sum(matrix[state]), 0) !== s.records) fail();
        const left = {absent: sum(matrix.absent), present: sum(matrix.present), unresolved: sum(matrix.unresolved)};
        const right = Object.fromEntries(states.map(state => [state, states.reduce((total, previous) => total + matrix[previous][state], 0)]));
        for (const [side, marginal] of [["baseline", left], ["candidate", right]]) {
          if (!row[side].attempts.outcomes.pending && marginal.unresolved) fail();
          if (!whole) {
            const bounds = row[side].case_reliability[feature];
            if (bounds.lower_count !== marginal.present || bounds.upper_count !== marginal.present + marginal.unresolved) fail();
          }
        }
        unresolved.push(left.unresolved + right.unresolved - matrix.unresolved.unresolved);
        const mapping = {all_trials_correct_response: ["gained_all_trials_correct", "lost_all_trials_correct"],
          any_wrong_response: ["new_any_wrong_response", "removed_any_wrong_response"],
          any_no_decision: ["new_any_no_decision", "removed_any_no_decision"], decision_flip: ["new_decision_flip", "removed_decision_flip"]}[feature];
        if (mapping && (row.case_changes[mapping[0]] !== matrix.absent.present || row.case_changes[mapping[1]] !== matrix.present.absent)) fail();
      }
      const unknown = row.case_changes.unresolved_pattern_comparison;
      if (unknown < Math.max(...unresolved) || unknown > Math.min(s.records,
          row.baseline.attempts.outcomes.pending + row.candidate.attempts.outcomes.pending,
          unresolved.reduce((a, b) => a + b, 0))) fail();
    };
    check(value.overall, true);
    const seen = new Set(), declared = value.groups.length - 3;
    for (const [index, row] of value.groups.entries()) {
      if (!keys(row, ["kind", "value", "study", "state", "baseline", "candidate", ...changeFields])) fail();
      if (index < declared) {
        if (row.kind !== "declared" || !bounded(row.value) || seen.has(row.value)) fail();
        seen.add(row.value);
      } else if (row.kind !== ["missing", "invalid", "unlisted"][index - declared] || row.value !== null) fail();
      check(row, false);
      if (row.study.trials_per_record !== value.overall.study.trials_per_record || row.study.unique_texts > value.overall.study.unique_texts) fail();
    }
    const total = select => value.groups.reduce((n, row) => n + select(row), 0);
    for (const name of ["records", "positive_records", "negative_records"]) if (total(r => r.study[name]) !== value.overall.study[name]) fail();
    if (total(r => r.study.unique_texts) < value.overall.study.unique_texts) fail();
    for (const kind of ["declared", "missing", "invalid", "unlisted"]) if (value.coverage[kind] !== total(r => r.kind === kind ? r.study.records : 0)) fail();
    if (value.coverage.all_records_in_declared_values !== (value.coverage.declared === value.overall.study.records) ||
        value.coverage.empty_declared_values !== value.groups.filter(r => r.kind === "declared" && !r.study.records).length) fail();
    // All leaves of these checked structures are counts, never rates to average.
    const reconcile = (overall, groups) => {
      for (const key of Object.keys(overall)) {
        if (typeof overall[key] === "object") reconcile(overall[key], groups.map(g => g[key]));
        else if (groups.reduce((n, g) => n + g[key], 0) !== overall[key]) fail();
      }
    };
    for (const field of changeFields) reconcile(value.overall[field], value.groups.map(g => g[field]));
    for (const side of ["baseline", "candidate"]) for (const bucket of Object.keys(bucketKeys)) {
      reconcile(value.overall[side].attempts[bucket], value.groups.map(g => g[side].attempts[bucket]));
    }
    const summary = base("LureBench group comparison", "Improvement does not erase new failures",
      `Reported ${value.field} groups on the same declared ${value.task} cases at threshold ${value.threshold}. No trialwise pairing or causal claim.`, meta);
    const gap = !value.coverage.all_records_in_declared_values || value.coverage.empty_declared_values > 0;
    summary.status = `Reported ${value.state.replaceAll("_", " ")}${gap ? " · coverage gaps" : ""} · unverified`;
    const fraction = r => r.denominator ? `${count(r.numerator)} / ${count(r.denominator)} (${ratio(r.value)})` : "Not measurable (0 / 0)";
    summary.metrics = [
      {label: "Baseline (self-reported)", value: value.overall.baseline.detector.name},
      {label: "Candidate (self-reported)", value: value.overall.candidate.detector.name},
      {label: "Declared groups with records", value: `${count(declared - value.coverage.empty_declared_values)} / ${count(declared)}`},
      {label: "Missing / invalid / unlisted cases", value: ["missing", "invalid", "unlisted"].map(k => count(value.coverage[k])).join(" / ")},
    ];
    const rows = [{...value.overall, label: "Whole study", state: value.state}, ...value.groups.map(g => ({...g,
      label: g.kind === "declared" ? `Declared: ${g.value}` : `${g.kind[0].toUpperCase()}${g.kind.slice(1)} attribute`}))];
    summary.comparisons = rows.map(r => ({label: r.label, state: r.state.replaceAll("_", " "), records: count(r.study.records),
      baseline: `Scored: ${fraction(r.baseline.attempts.scored_fraction)}; correct / planned: ${fraction(r.baseline.attempts.correct_response_fraction)}; answered accuracy: ${fraction(r.baseline.attempts.answered_only_accuracy)}`,
      candidate: `Scored: ${fraction(r.candidate.attempts.scored_fraction)}; correct / planned: ${fraction(r.candidate.attempts.correct_response_fraction)}; answered accuracy: ${fraction(r.candidate.attempts.answered_only_accuracy)}`,
      nonresponses: ["baseline", "candidate"].map(side => `${side}: ${["error", "abstained", "pending"].map(k => count(r[side].attempts.outcomes[k])).join(" / ")}`).join("; "),
      newWrong: count(r.case_changes.new_any_wrong_response), removedWrong: count(r.case_changes.removed_any_wrong_response),
      unresolved: count(r.case_changes.unresolved_pattern_comparison)}));
    summary.patternChanges = rows.flatMap(r => changes.map(change => ({label: r.label, change: change.replaceAll("_", " "),
      total: count(r.case_changes[change]), negative: count(r.by_expected_class.negative[change]), positive: count(r.by_expected_class.positive[change])})));
    summary.frequencyChanges = rows.flatMap(r => metrics.map(metric => ({label: r.label, metric: metric.replaceAll("_", " "),
      ...Object.fromEntries(directions.map(d => [d, count(r.count_change_summary[metric][d])])),
      negative: directions.map(d => count(r.count_changes_by_expected_class.negative.directions[metric][d])).join(" / "),
      positive: directions.map(d => count(r.count_changes_by_expected_class.positive.directions[metric][d])).join(" / ")})));
    summary.bindings = Object.entries(value.sources).map(([key, hash]) => binding(key.replaceAll("_", " "), hash));
    summary.privacy = ["No file upload. Group values, small counts, detector names and unsalted hashes may identify people. Keep this evidence private; it is not anonymized."];
    summary.warnings = [
      "Displayed counts and group totals are checked, not source hashes or per-case membership. Run lurebench verify-trial-slice-comparison with all seven original inputs and the report.",
      "New and removed wrong responses are separate patterns, not a net safety score. Removed wrong does not necessarily mean correct: the candidate may abstain or error. Frequency changes are marginal pending-completion bounds, not significance or causal effects.",
      "Empty groups, unresolved cases and nonresponses remain visible. Complete accounting, plausible counts or matching replay is not a deployment pass, fairness certification or authentication of execution.",
    ];
    return summary;
  }

  function predictionImportSummary(value, meta) {
    const fail = () => { throw new Error("Invalid external prediction import"); };
    const keys = (o, expected) => o && typeof o === "object" && !Array.isArray(o) &&
      JSON.stringify(Object.keys(o).sort()) === JSON.stringify(expected.slice().sort());
    const bounded = s => typeof s === "string" && s.trim().length > 0 && Array.from(s).length <= 256 &&
      !/[\u0000-\u001f\u007f]/u.test(s) && !Array.from(s).some(c => c.codePointAt(0) >= 0xd800 && c.codePointAt(0) <= 0xdfff);
    const integer = n => Number.isSafeInteger(n) && n >= 0 && n <= 10000;
    const c = value.counts;
    if (!keys(value, ["schema", "task", "detector", "sources", "cache", "counts", "limitations"]) ||
        value.schema !== "lurebench-prediction-import-v1" || !["fraud", "provenance"].includes(value.task) ||
        !keys(value.detector, ["name", "context", "namespace"]) ||
        !bounded(value.detector.name) || !bounded(value.detector.context) || !digest(value.detector.namespace) ||
        !keys(value.sources, ["dataset_sha256", "predictions_sha256"]) ||
        !Object.values(value.sources).every(digest) || !keys(value.cache, ["file", "sha256"]) ||
        value.cache.file !== "scores.json" || !digest(value.cache.sha256) ||
        !keys(c, ["records", "unique_texts", "scored_records", "abstained_records"]) ||
        !Object.values(c).every(integer) || c.records < 1 || c.unique_texts < 1 || c.unique_texts > c.records ||
        c.scored_records + c.abstained_records !== c.records ||
        !Array.isArray(value.limitations) || value.limitations.length > 32 || !value.limitations.every(bounded)) fail();
    const summary = base("External prediction import", "Bring your own detector results",
      "A local import receipt, not authentication or evidence of detector quality.", meta);
    summary.status = "Import claim · unverified";
    summary.metrics = [
      {label: "Detector (self-reported)", value: value.detector.name},
      {label: "Positive class", value: value.task === "fraud" ? "Fraud" : "AI-authored"},
      {label: "Records", value: count(c.records)},
      {label: "Scored / abstained", value: `${count(c.scored_records)} / ${count(c.abstained_records)}`},
      {label: "Unique text cache entries", value: count(c.unique_texts), note: "Shared text is not an independent trial"},
    ];
    summary.bindings = [binding("Dataset bytes", value.sources.dataset_sha256),
      binding("External prediction bytes", value.sources.predictions_sha256),
      binding("Replay cache bytes", value.cache.sha256), binding("Replay namespace", value.detector.namespace)];
    summary.privacy = ["This view uploads no files. IDs and message bodies are absent from this receipt; hashes and detector names are not anonymization."];
    summary.warnings = [
      "The browser checks shape and count consistency, not source files or hashes. Run lurebench verify-predictions with the original dataset, predictions and import directory.",
      "Detector identity, score semantics and experiment context are self-reported. Import does not prove score correctness, calibrated probabilities or deployment safety.",
      "Pending or failed external calls must not be relabeled as abstentions. Replayed scores are not fresh model trials.",
    ];
    return summary;
  }

  function panelSummary(value, meta) {
    const fail = () => { throw new Error("Invalid planned comparison panel"); };
    const integer = n => Number.isSafeInteger(n) && n >= 0 && n <= 50_000;
    const probability = p => p === null || (typeof p === "number" && Number.isFinite(p) && p >= 0 && p <= 1);
    const delta = p => p === null || (typeof p === "number" && Number.isFinite(p) && p >= -1 && p <= 1);
    const close = (a, b) => typeof a === "number" && Math.abs(a - b) < 1e-12;
    const comparisons = object(value.comparisons, "panel comparisons");
    const names = Object.keys(comparisons).sort();
    const family = object(value.family_adjustment, "panel family adjustment");
    const adjusted = object(family.adjusted_p_values, "panel adjusted p-values");
    if (value.schema_version !== 1 || names.length < 1 || names.length > 32 ||
        names.some(n => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(n)) ||
        family.method !== "holm_step_down_bonferroni" || family.planned_comparisons !== names.length ||
        JSON.stringify(Object.keys(adjusted).sort()) !== JSON.stringify(names)) fail();
    const synthetic = value.demonstration && value.demonstration.synthetic === true;
    const summary = base("LureBench comparison panel", synthetic ? "Synthetic comparison tutorial" : "Planned detector comparisons",
      "Cached baseline comparisons with declared-family adjustment. Descriptive evidence, not a winner or deployment decision.", meta);
    summary.status = synthetic ? "Synthetic illustration" : "Comparison only";
    summary.metrics.push({label: "Planned comparisons", value: count(names.length)});
    let total = null;
    let available = 0;
    for (const name of names) {
      const comparison = object(comparisons[name], "paired comparison");
      const overall = object(comparison.overall, "comparison outcomes");
      const test = object(comparison.paired_test, "comparison test");
      const raw = test.p_value;
      const corrected = adjusted[name];
      if (!integer(overall.records) || !overall.records || !integer(overall.coanswered) ||
          overall.coanswered > overall.records || !close(overall.coanswered_coverage, overall.coanswered / overall.records) ||
          !delta(overall.coanswered_accuracy_delta) || (overall.coanswered === 0) !== (overall.coanswered_accuracy_delta === null) ||
          !probability(raw) || !probability(corrected) || (raw === null) !== (corrected === null) ||
          (raw !== null && corrected + 1e-12 < raw) ||
          !["exact_two_sided_block_sign_flip", "exact_conditional_two_sided_mcnemar"].includes(test.method)) fail();
      if (total !== null && total !== overall.records) fail();
      total = overall.records;
      available += raw !== null;
      const bounds = object(overall.all_record_binary_completion_delta_bounds, "completion bounds");
      if (!delta(bounds.lower) || !delta(bounds.upper) || bounds.lower === null || bounds.upper === null || bounds.lower > bounds.upper) fail();
      const p = n => n === null ? "Unavailable" : n.toPrecision(4);
      const d = n => n === null ? "Not measurable" : `${(n * 100).toFixed(2)} pp`;
      summary.metrics.push(
        {label: `${name} · paired coverage`, value: `${count(overall.coanswered)} / ${count(overall.records)}`},
        {label: `${name} · accuracy difference`, value: d(overall.coanswered_accuracy_delta), note: "Candidate minus baseline; co-answered only"},
        {label: `${name} · raw / Holm p`, value: `${p(raw)} / ${p(corrected)}`, note: test.method.replaceAll("_", " ")},
        {label: `${name} · completion bounds`, value: `${d(bounds.lower)} to ${d(bounds.upper)}`, note: "All-record logical bounds, not confidence intervals"},
      );
    }
    if (family.available_tests !== available) fail();
    const common = object(value.all_models_coanswered, "common cohort");
    const accuracies = object(common.candidate_accuracies, "common accuracies");
    if (!integer(common.records) || !integer(common.excluded_records) ||
        common.records + common.excluded_records !== total || !close(common.coverage, common.records / total) ||
        !integer(common.positive_records) || !integer(common.negative_records) ||
        common.positive_records + common.negative_records !== common.records ||
        JSON.stringify(Object.keys(accuracies).sort()) !== JSON.stringify(names) ||
        ![common.baseline_accuracy, ...Object.values(accuracies)].every(p => probability(p) && (common.records === 0) === (p === null))) fail();
    summary.metrics.unshift(
      {label: "All-model common cohort", value: `${count(common.records)} / ${count(total)}`, note: "Selected by every model answering; not necessarily representative"},
      {label: "Common baseline accuracy", value: ratio(common.baseline_accuracy)},
    );
    for (const name of names) summary.metrics.push({label: `${name} · common accuracy`, value: ratio(accuracies[name])});
    if (value.plan_sha256 !== undefined) {
      if (!digest(value.plan_sha256)) fail();
      summary.bindings.push(binding("Declared plan bytes", value.plan_sha256));
    }
    summary.privacy = ["Aggregate outcomes only; report display does not upload messages or caches."];
    summary.warnings = [
      synthetic ? "Fixed synthetic label-based scores, not measured model performance." : "No automatic winner, significance, equivalence, or deployment decision.",
      "Browser checks display fields, not cache provenance, exact p-values, honest lineage, preregistration, or statistical assumptions. Reproduce with LureBench compare-panel.",
      "Common-cohort accuracy excludes abstentions; completion bounds are not confidence intervals. Holm adjustment does not correct repeated peeking.",
    ];
    return summary;
  }

  function uncertaintySummary(value, meta) {
    const fail = () => { throw new Error("Invalid detector uncertainty report"); };
    const integer = (n, maximum = 50_000) => Number.isSafeInteger(n) && n >= 0 && n <= maximum;
    const close = (a, b) => b === null ? a === null : typeof a === "number" && Math.abs(a - b) < 1e-12;
    const sample = object(value.sample, "uncertainty sample");
    const counts = object(sample.decision_counts, "uncertainty counts");
    const names = ["accuracy", "mcc", "recall", "fpr", "auc", "answer_coverage", "positive_answer_coverage", "negative_answer_coverage"];
    const metrics = object(value.metrics, "uncertainty metrics");
    const countNames = ["tp", "fp", "tn", "fn", "abstained_positive", "abstained_negative"];
    if (value.schema_version !== 1 || value.method !== "whole_group_percentile_v1" ||
        !["record", "declared_group"].includes(value.resampling_unit) ||
        typeof value.confidence !== "number" || !(value.confidence > 0 && value.confidence < 1) ||
        typeof value.threshold !== "number" || !(value.threshold >= 0 && value.threshold <= 1) ||
        !integer(value.seed, Number.MAX_SAFE_INTEGER) ||
        !integer(value.requested_replicates, 10_000) || !value.requested_replicates ||
        !integer(sample.records) || !sample.records || sample.records * value.requested_replicates > 50_000_000 ||
        !integer(sample.resampling_units, sample.records) || !sample.resampling_units ||
        JSON.stringify(Object.keys(metrics).sort()) !== JSON.stringify([...names].sort()) ||
        JSON.stringify(Object.keys(counts).sort()) !== JSON.stringify([...countNames].sort()) ||
        countNames.some(name => !integer(counts[name])) ||
        countNames.reduce((total, name) => total + counts[name], 0) !== sample.records) fail();
    const k = sample.resampling_units;
    if (!integer(sample.smallest_unit_records, sample.records) || !sample.smallest_unit_records ||
        !integer(sample.largest_unit_records, sample.records) || sample.largest_unit_records < sample.smallest_unit_records ||
        k * sample.smallest_unit_records > sample.records || k * sample.largest_unit_records < sample.records ||
        !close(sample.largest_unit_fraction, sample.largest_unit_records / sample.records) ||
        (k === 1 && (sample.smallest_unit_records !== sample.records || sample.largest_unit_records !== sample.records)) ||
        (value.resampling_unit === "record" && (k !== sample.records || sample.smallest_unit_records !== 1 || sample.largest_unit_records !== 1)) ||
        value.executed_replicates !== (k === 1 ? 0 : value.requested_replicates)) fail();
    const {tp, fp, tn, fn, abstained_positive: ap, abstained_negative: an} = counts;
    const positive = tp + fn, negative = tn + fp, answered = positive + negative;
    for (const [field, n] of [["units_with_positive_records", positive + ap], ["units_with_negative_records", negative + an], ["units_with_answered_records", answered]]) {
      if (!integer(sample[field], Math.min(k, n)) || (sample[field] === 0) !== (n === 0)) fail();
    }
    if (sample.units_with_positive_records + sample.units_with_negative_records < k) fail();
    const denominator = (tp + fp) * positive * negative * (tn + fn);
    const expected = {
      accuracy: answered ? (tp + tn) / answered : null,
      mcc: denominator ? (tp * tn - fp * fn) / Math.sqrt(denominator) : null,
      recall: positive ? tp / positive : null, fpr: negative ? fp / negative : null,
      answer_coverage: answered / sample.records,
      positive_answer_coverage: positive + ap ? positive / (positive + ap) : null,
      negative_answer_coverage: negative + an ? negative / (negative + an) : null,
    };
    const replicated = object(value.replicate_records, "uncertainty replicate sizes");
    if (k === 1) {
      if (replicated.minimum !== null || replicated.maximum !== null) fail();
    } else if (!integer(replicated.minimum, k * sample.largest_unit_records) ||
               !integer(replicated.maximum, k * sample.largest_unit_records) ||
               replicated.minimum < k * sample.smallest_unit_records || replicated.maximum < replicated.minimum) fail();
    const fingerprint = object(value.input_fingerprint, "uncertainty fingerprint");
    if (fingerprint.profile !== "lurebench-uncertainty-effective-inputs-v1" || !digest(fingerprint.sha256)) fail();
    const summary = base("LureBench detector uncertainty", "Detector uncertainty by sampling unit",
      "Nominal whole-group percentile intervals from cached scores. Descriptive evidence, not an approval or deployment decision.", meta);
    summary.status = "Uncertainty only";
    summary.metrics = [
      {label: "Records / resampling units", value: `${count(sample.records)} / ${count(k)}`, note: value.resampling_unit.replaceAll("_", " ")},
      {label: "Largest unit", value: `${count(sample.largest_unit_records)} records (${ratio(sample.largest_unit_fraction)})`},
      {label: "Answered records", value: `${count(answered)} / ${count(sample.records)}`, note: "Performance metrics exclude abstentions"},
      {label: "Nominal confidence", value: ratio(value.confidence), note: "Not simultaneous or guaranteed coverage"},
      {label: "Executed / requested replicates", value: `${count(value.executed_replicates)} / ${count(value.requested_replicates)}`},
    ];
    let conditional = false;
    for (const name of names) {
      const interval = object(metrics[name], "uncertainty interval");
      const validNumber = n => typeof n === "number" && Number.isFinite(n) && n >= (name === "mcc" ? -1 : 0) && n <= 1;
      if ((interval.estimate !== null && !validNumber(interval.estimate)) ||
          !integer(interval.defined_replicates, value.executed_replicates) ||
          !integer(interval.undefined_replicates, value.executed_replicates) ||
          interval.defined_replicates + interval.undefined_replicates !== value.executed_replicates ||
          (interval.estimate === null && interval.defined_replicates !== 0) ||
          interval.conditional_on_defined !== (interval.undefined_replicates > 0)) fail();
      if (name === "auc") {
        if ((interval.estimate === null) !== !(positive && negative)) fail();
      } else if (!close(interval.estimate, expected[name])) fail();
      const status = interval.estimate === null ? "undefined_estimate" : k === 1 ? "insufficient_resampling_units" :
        !interval.defined_replicates ? "no_defined_replicates" : "available";
      if (interval.status !== status || (status === "available"
          ? !validNumber(interval.lower) || !validNumber(interval.upper) || interval.lower > interval.upper
          : interval.lower !== null || interval.upper !== null)) fail();
      const format = n => n === null ? "Undefined" : n.toFixed(4);
      summary.metrics.push({label: name.replaceAll("_", " "),
        value: status === "available" ? `${format(interval.estimate)} [${format(interval.lower)}, ${format(interval.upper)}]` : `${format(interval.estimate)} · interval unavailable`,
        note: `${status.replaceAll("_", " ")}; defined ${interval.defined_replicates}/${value.executed_replicates}${interval.conditional_on_defined ? "; conditional on defined draws" : ""}`});
      conditional ||= interval.conditional_on_defined;
    }
    summary.bindings.push(binding("Effective input fingerprint", fingerprint.sha256));
    if (value.source !== undefined) {
      const source = object(value.source, "uncertainty source");
      if (!digest(source.dataset_sha256) || !["fraud", "provenance"].includes(source.task) ||
          source.grouping !== (value.resampling_unit === "record" ? "record" : "lineage")) fail();
      summary.bindings.push(binding("Declared dataset bytes", source.dataset_sha256));
    }
    summary.privacy = ["This view does not upload the report, messages, or caches. Fingerprints are not anonymization."];
    summary.warnings = [
      "Browser checks displayed counts, ranges, and consistency; it does not rerun bootstrap draws, recompute AUC or fingerprints, or authenticate the report. Use lurebench verify-uncertainty with the reviewed inputs and controls.",
      "Declared groups do not prove independence or representative sampling. Few or dominant groups, missing ancestry, and perfect boundary scores can make nominal intervals misleading.",
      "Performance concerns answered records only. These intervals are not adjusted for simultaneous comparisons, model selection, or repeated inspection, and are not deployment-safety guarantees.",
    ];
    if (k === 1) summary.warnings.unshift("Only one resampling unit: no uncertainty interval was estimated.");
    if (conditional) summary.warnings.unshift("Some metric draws were undefined. Displayed intervals exclude them and are conditional on defined draws.");
    return summary;
  }

  function labelEvidenceSummary(value, meta) {
    if (!labelEvidence) throw new Error("Reference-label inspector failed to load");
    const rates = value.schema === "lurebench-label-rates-v1";
    let inspection, referenceInspection;
    try {
      inspection = rates ? labelEvidence.validateRates(value) : labelEvidence.validateSensitivity(value);
      referenceInspection = rates ? labelEvidence.validateSensitivity(value.reference_report) : inspection;
    } catch (error) {
      // Keep report identifiers and untrusted values out of user-facing errors.
      throw new Error("Invalid reference-label evidence: review the format, limits and arithmetic");
    }
    const reference = rates ? value.reference_report : value;
    const analysis = reference.analysis;
    const signed = n => n > 0 ? `+${n}` : String(n);
    const fraction = endpoint => endpoint === null ? "Not measurable"
      : `${signed(endpoint.numerator)}/${endpoint.denominator}`;
    const range = (bound, endpoint) => bound.direction === "undefined" ? "Not measurable · undefined"
      : `[${endpoint(bound.lower)}, ${endpoint(bound.upper)}] · ${bound.direction}`;
    const summary = base(
      rates ? "LureBench conditional reference rates" : "LureBench reference-label sensitivity",
      rates ? "Could disputed labels change the error-rate comparison?" : "Does the comparison depend on disputed labels?",
      "Candidate minus baseline on the same finite cases and trials. Internal arithmetic is checked; source evidence and reviewer judgments are not authenticated.",
      meta,
    );
    summary.status = "Reported / unverified";
    summary.labelInspection = inspection;
    summary.referenceInspection = referenceInspection;
    const total = analysis.total_observations_per_system;
    summary.metrics = [
      {label: "Cases retained", value: String(analysis.records), note: "Including disputed, uncertain and unreviewed cases"},
      {label: "Scheduled trials per case", value: String(analysis.trials_per_record), note: `${total} slots per system`},
      ...["baseline", "candidate"].map(system => {
        const counts = analysis.outcomes[system];
        return {label: `${system === "baseline" ? "Baseline" : "Candidate"} no-decisions`,
          value: `${counts.abstained + counts.error + counts.pending}/${total}`,
          note: `${counts.abstained} abstained · ${counts.error} errors · ${counts.pending} pending`};
      }),
    ];
    summary.labelCounts = ["correct", "wrong"].map(metric => ({
      label: `${metric === "correct" ? "Correct" : "Wrong"} responses`,
      original: signed(referenceInspection.original[metric]),
      observed: range(referenceInspection.observed[metric], signed),
      completion: range(referenceInspection.completion[metric], signed),
    }));
    const names = {
      false_positive_response: "False-positive responses (benign class)",
      false_negative_response: "False-negative responses (fraud class)",
      benign_no_decision: "No decisions (benign class)",
      fraud_no_decision: "No decisions (fraud class)",
    };
    const presence = {
      always_present: "Always present",
      sometimes_absent: "Sometimes absent — conditional on presence",
      always_absent: "Always absent — undefined",
    };
    summary.labelRates = rates ? Object.entries(names).map(([key, label]) => {
      const metric = inspection.analysis.metrics[key];
      const classes = metric.class_records;
      return {label, presence: presence[metric.class_presence],
        classRecords: `${classes.required} required / ${classes.optional} optional / ${classes.excluded} excluded`,
        original: fraction(metric.original), observed: range(metric.observed, fraction),
        completion: range(metric.completion, fraction)};
    }) : [];
    summary.labelCoverage = [
      ["agreed_benign", "Agreed benign"], ["agreed_fraud", "Agreed fraud"],
      ["disagreed", "Binary disagreement"], ["uncertain", "Uncertain"],
      ["unreviewed", "Unreviewed"],
    ].map(([key, label]) => ({label, count: String(referenceInspection.review_coverage[key])}));
    summary.labelPairs = Object.entries(referenceInspection.review_coverage.pairs)
      .map(([label, number]) => ({label, count: String(number)}));
    summary.bindings = Object.entries(reference.sources).map(([key, hash]) => binding(
      `Declared ${key.replace(/_sha256$/, "").replaceAll("_", " ")} bytes`, hash,
    ));
    summary.privacy = [
      "No report or source message is uploaded or stored by this view. Raw reports contain case identifiers; counts and hashes can still identify people or groups.",
      "Only aggregate results are displayed. This is not anonymization, redaction or permission to share the original report.",
    ];
    summary.warnings = [
      `Use lurebench verify-label-${rates ? "rates" : "sensitivity"} with the original dataset, both plans, both outcome files and review evidence. Arithmetic checks do not rehash those sources or authenticate execution, labels or reviewers.`,
      "One allowed reference per case is shared across both systems and all its trials. Agreement is a working assumption, not truth; stored-label results can fall outside the allowed-reference bounds.",
      "These are finite, separate marginal extrema, not confidence intervals, jointly attainable claims, population estimates or deployment approval. Pending work remains unresolved, never an inferred successful response.",
      "Rates use all scheduled slots, including abstentions, errors and pending work, not answered-only confusion-matrix denominators. Sometimes-absent class bounds apply only when that class exists; always-absent classes are undefined, not zero risk.",
    ];
    return summary;
  }

  function summarizeArtifact(value) {
    const meta = unwrap(value);
    const statement = meta.statement;
    let summary;
    if (["lurebench-label-sensitivity-v1", "lurebench-label-rates-v1"].includes(statement.schema)) summary = labelEvidenceSummary(statement, meta);
    else if (statement.schema === "lurebench-trial-report-v1") summary = trialReportSummary(statement, meta);
    else if (statement.schema === "lurebench-trial-slice-report-v1") summary = trialSliceSummary(statement, meta);
    else if (statement.schema === "lurebench-trial-slice-comparison-v1") summary = trialSliceComparisonSummary(statement, meta);
    else if (statement.schema === "lurebench-prediction-import-v1") summary = predictionImportSummary(statement, meta);
    else if (statement.analysis === "planned_baseline_detector_comparisons") summary = panelSummary(statement, meta);
    else if (statement.analysis === "detector_cluster_uncertainty") summary = uncertaintySummary(statement, meta);
    else if (statement.predicateType) summary = statementSummary(statement, meta);
    else if (statement.schema === PILOT_GATE) summary = pilotGateSummary(statement, meta);
    else if (statement.schema === DEFENDER_REPORT) summary = defenderSummary(statement, meta);
    else if (statement.schema === SHADOW_REPORT) summary = shadowSummary(statement, meta);
    else if (statement.schema === LUREWATCH_ENTRY) summary = lurewatchEntrySummary(statement, meta);
    else if (statement.schema === LUREBOUNDARY_EVALUATION) summary = boundaryEvaluationSummary(statement, meta);
    else if (statement.schema === LUREBOUNDARY_PLAN) summary = boundaryPlanSummary(statement, meta);
    else if (statement.schema === LUREBOUNDARY_ENTRY) summary = boundaryEntrySummary(statement, meta);
    else if (statement.schema === COVERAGE_EVALUATION) summary = coverageSummary(statement, meta);
    else if (statement.schema === DELEGATION_EVALUATION) summary = delegationSummary(statement, meta);
    else if (statement.schema === IR_EVALUATION) summary = irSummary(statement, meta);
    else if (statement.schema === AGENT_PORTFOLIO) summary = portfolioSummary(statement, meta);
    else if (statement.schema === WITNESS_REQUEST) summary = witnessRequestSummary(statement, meta);
    else if (statement.schema === WITNESS_RECEIPT) summary = witnessReceiptSummary(statement, meta);
    else if (statement.schema === INVARIANT_PLAN) summary = invariantPlanSummary(statement, meta);
    else if (statement.schema === INVARIANT_EVALUATION) summary = invariantEvaluationSummary(statement, meta);
    else if (statement.schema === INVARIANT_BUNDLE) summary = invariantBundleSummary(statement, meta);
    else if (statement.schema === INVARIANT_COMPARISON) summary = invariantComparisonSummary(statement, meta);
    else if (statement.schema === RANGE_EVALUATION) summary = rangeEvaluationSummary(statement, meta);
    else if (statement.schema === RANGE_BUNDLE) summary = rangeBundleSummary(statement, meta);
    else if (statement.schema === RANGE_COMPARISON) summary = rangeComparisonSummary(statement, meta);
    else if (statement.schema === RUNTIME_EVALUATION) summary = runtimeEvaluationSummary(statement, meta);
    else if (statement.schema === RUNTIME_BUNDLE) summary = runtimeBundleSummary(statement, meta);
    else if (statement.schema === RUNTIME_COMPARISON) summary = runtimeComparisonSummary(statement, meta);
    else if (statement.schema === REVOKE_EVALUATION) summary = revocationEvaluationSummary(statement, meta);
    else if (statement.schema === REVOKE_BUNDLE) summary = revocationBundleSummary(statement, meta);
    else if (statement.schema === REVOKE_COMPARISON) summary = revocationComparisonSummary(statement, meta);
    else if (statement.schema === REVOKE_REGISTRY) summary = revocationRegistrySummary(statement, meta);
    else if (statement.schema === REVOKE_REGISTRY_ENTRY) summary = revocationRegistryEntrySummary(statement, meta);
    else if (statement.schema === REVOKE_REGISTRY_INCLUSION) summary = revocationRegistryInclusionSummary(statement, meta);
    else if (statement.schema === REVOKE_REGISTRY_CONSISTENCY) summary = revocationRegistryConsistencySummary(statement, meta);
    else if (statement.schema === REVOKE_REGISTRY_HEAD_COMPARISON) summary = revocationRegistryHeadComparisonSummary(statement, meta);
    else if (statement.schema === REVOKE_TOPOLOGY_AUDIT) summary = revocationTopologySummary(statement, meta);
    else if (statement.schema === REVOKE_OTEL_PROJECTION) summary = revocationOtelProjectionSummary(statement, meta);
    else if (statement.schema === REVOKE_DEPLOYMENT_GATE) summary = revocationDeploymentGateSummary(statement, meta);
    else if (statement.schema === IDENTITY_EVALUATION) summary = identityEvaluationSummary(statement, meta);
    else if (statement.schema === IDENTITY_BUNDLE) summary = identityBundleSummary(statement, meta);
    else if (statement.schema === IDENTITY_CAMPAIGN_VERIFICATION) summary = identityCampaignVerificationSummary(statement, meta);
    else if (statement.schema === IDENTITY_TOPOLOGY_AUDIT) summary = identityTopologySummary(statement, meta);
    else if (statement.schema === IDENTITY_OTEL_PROJECTION) summary = identityOtelProjectionSummary(statement, meta);
    else if (statement.schema === ARTIFACT_VERIFICATION) summary = artifactVerificationSummary(statement, meta);
    else if (statement.schema === RECALL_VERIFICATION) summary = recallVerificationSummary(statement, meta);
    else if (statement.schema === ATTEST_VERIFICATION) summary = attestVerificationSummary(statement, meta);
    else if (statement.schema === LUREBOM_VERIFICATION) summary = lureBomVerificationSummary(statement, meta);
    else if (statement.schema === LURECHANNEL_VERIFICATION) summary = lureChannelVerificationSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_VERIFICATION) summary = lureMandateVerificationSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_CONFORMANCE) summary = lureMandateConformanceSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_AUTHENTICATED_CONFORMANCE) summary = lureMandateAuthenticatedConformanceSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_PAIRWISE) summary = lureMandatePairwiseSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_COUNTERFACTUAL) summary = lureMandateCounterfactualSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_SEQUENCE) summary = lureMandateSequenceSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_AUTHENTICATED) summary = lureMandateAuthenticatedSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_OTEL) summary = lureMandateOtelSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_AUTHENTICATED_OTEL) summary = lureMandateAuthenticatedOtelSummary(statement, meta);
    else if (statement.schema === LUREMANDATE_KEY_POLICY) summary = lureMandateKeyPolicySummary(statement, meta);
    else if (statement.schema === LUREMANDATE_GATE) summary = lureMandateGateSummary(statement, meta);
    else if (statement.schema === IDENTITY_DEPLOYMENT_GATE) summary = identityDeploymentGateSummary(statement, meta);
    else throw new Error("Unsupported evidence artifact. Choose a LureEval, Pilot Gate, Defender, Shadow, LureProof, SCuBA, LureWatch, LureBoundary, LureInvariant, LureRange, runtime mediation, LureRevoke, LureIdentity, LureArtifact, LureRecall, LureAttest, LureBOM, LureChannel, LureMandate, coverage, delegation, LureIR, portfolio, or witness artifact.");
    if (meta.signed) summary.warnings.unshift("A DSSE signature is present but is not cryptographically authenticated by this browser view. Verify it with the CLI and a trusted public key.");
    else summary.warnings.unshift("This artifact is unsigned or was supplied without an envelope; issuer identity is not authenticated.");
    return summary;
  }

  function parseArtifact(text) {
    if (typeof text !== "string" || new TextEncoder().encode(text).length > MAX_ARTIFACT_BYTES) {
      throw new Error("Evidence file exceeds the 8 MB safety limit");
    }
    let value;
    try { value = parseStrictJson(text); }
    catch (error) { throw new Error("Evidence file is not valid JSON"); }
    return summarizeArtifact(value);
  }

  return {MAX_ARTIFACT_BYTES, parseStrictJson, parseArtifact, summarizeArtifact, unwrap};
});
