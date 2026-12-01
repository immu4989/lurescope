"""Consumer-only policy documents, independent of the installed producer API.

The v3 identity is assembled from the published wire contract, not the consumer
validator. Paired producer/export tests live separately in test_bound_policy.py.
These synthetic two-record policies make no deployment or accuracy claim.
"""

import hashlib
import json


def write_policy(path, *, artifact=None):
    payload = {
        "schema_version": 1, "policy_id": "synthetic-consumer-policy",
        "detector": "tfidf-logreg", "task": "fraud", "threshold": .9,
        "objective": "max_mcc", "target_fpr": None, "validation_records": 2,
        "validation_sha256": "b047968d3e32c5d9c9ff3b32134c2e5b789a42a0432beb4a6c3726a6a274ac72",
        "created_at": "2026-11-19T00:00:00Z", "evaluation_sha256": None,
        "validation_true_positives": None, "validation_recall": None,
        "risk_control": None, "detector_binding": None,
    }
    if artifact is not None:
        payload.update(schema_version=3,
            evaluation_sha256="72485c9a9a6592080fc8d5cc18cecf591bf5d6f325d725e2e2de62ab132fb9cf",
            detector_binding={"profile": "lurescope-portable-tfidf-exact-v1",
                "artifact_sha256": artifact, "implementation_sha256": "b" * 64,
                "runtime_sha256": "c" * 64})
        material = {key: payload[key] for key in (
            "detector", "task", "objective", "validation_records", "validation_sha256",
            "evaluation_sha256", "validation_true_positives", "risk_control", "detector_binding",
        )}
        material.update(contract="decision-policy-bound-evidence-v1", threshold_hex=.9.hex(),
                        target_fpr_hex=None, validation_recall_hex=None)
        raw = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        payload["policy_id"] = "tfidf-logreg-" + digest
    path.write_text(json.dumps(payload), encoding="utf-8")
    return payload
