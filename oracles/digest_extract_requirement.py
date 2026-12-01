"""Independent GP 1.3.1 §6.3.3 oracle for initial SHA-256 extraction.

The GP model keeps digest bytes symbolic. A fresh operation hashes the empty
input; partial, repeated and XOF extraction remain unbound.
"""
from __future__ import annotations

import hashlib


CARD = "GP131-TEE_DigestExtract-extract_stream"
SHA256 = 0x50000004


def _returned(observations: list[dict], index: int, code: int | None) -> bool:
    return (index < len(observations)
            and observations[index].get("outcome") == "return"
            and observations[index].get("api_result") == code)


def assess_digest_extract(binding: dict, steps: list[dict],
                          observations: list[dict], mask: int = 0x7F,
                          capture_error: str | None = None) -> dict:
    del mask
    if (binding.get("source_case_id") != CARD
            or binding.get("api") != "TEE_DigestExtract"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("digest extraction: unreviewed GP binding")
    slot = binding.get("watched_slot")
    if type(slot) is not int or slot < 0:
        raise ValueError("digest extraction: watched operation required")
    result = {
        **{key: binding[key] for key in ("template", "api", "source_case_id",
                                          "instance_id") if key in binding},
        "watched_slot": slot, "binding_status": "partial_binding",
        "scope": binding["scope"], "applicability": "not_established",
        "exercise": "missed", "status": "not_applicable", "issues": [],
        "witness_indices": None, "protocols": [],
        "unbound_clauses": ["prior DigestUpdate", "partial and repeated extraction",
                            "XOF", "extracting state metadata", "hardware failures"],
    }
    for start in range(len(steps) - 1):
        alloc, extract = steps[start:start + 2]
        if not (alloc.get("op") == "op_alloc" and alloc.get("slot") == slot
                and alloc.get("algorithm") == SHA256 and alloc.get("mode") == 5
                and alloc.get("bits") == 0
                and extract.get("op") == "digest_extract" and extract.get("slot") == slot
                and extract.get("hash_capacity") in {32, 64}):
            continue
        if not _returned(observations, start, 0):
            continue
        witness = {"allocate": start, "extract": start + 1}
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [], "witness_indices": witness}
        result["protocols"].append(protocol)
        if len(observations) <= start + 1:
            protocol["issues"].append({"step": start + 1, "field": "observation",
                                        "message": "missing extraction response"})
            continue
        protocol["exercise"] = "achieved"
        expected = hashlib.sha256(b"").hexdigest()
        checks = [
            (start + 1, "return", _returned(observations, start + 1, 0), True),
            (start + 1, "hashLen", observations[start + 1].get("outputs", {}).get("hashLen"), 32),
            (start + 1, "hashHex", observations[start + 1].get("outputs", {}).get("hashHex"), expected),
        ]
        for index, field, actual, required in checks:
            if actual != required:
                protocol["issues"].append({"step": index, "field": field,
                                            "expected": required, "actual": actual})
        protocol["status"] = "fail" if protocol["issues"] else "pass"
    protocols = result["protocols"]
    if protocols:
        failures = [p for p in protocols if p["status"] == "fail"]
        incomplete = [p for p in protocols if p["status"] == "inconclusive"]
        result["applicability"] = "established"
        result["exercise"] = ("achieved" if any(p["exercise"] == "achieved"
                                               for p in protocols) else "unknown")
        result["status"] = ("fail" if failures else "inconclusive"
                            if incomplete or capture_error else "pass")
        selected = (failures or incomplete or protocols)[0]
        result["witness_indices"] = selected["witness_indices"]
        result["issues"] = [{**issue, "protocol_index": n}
                            for n, p in enumerate(protocols)
                            for issue in p["issues"]]
        if capture_error:
            result["issues"].append({"field": "observation", "message": capture_error})
        result["protocol_counts"] = {
            "applicable": len(protocols),
            "completed": sum(p["exercise"] == "achieved" for p in protocols),
            "passed": sum(p["status"] == "pass" for p in protocols),
            "failed": len(failures), "incomplete": len(incomplete),
        }
    elif capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown",
                       "status": "inconclusive",
                       "issues": [{"field": "observation", "message": capture_error}]})
    else:
        result["reason"] = "no_successfully_allocated_SHA256_initial_extract_protocol"
    return result
