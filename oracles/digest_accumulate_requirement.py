"""Independent public-observation oracle for GP 1.3.1 §6.3.1, p.203.

The Maude digest is symbolic.  This checker uses the known caller input and
Python hashlib to test SHA-256 output bytes and the void response of each
DigestUpdate call. It never reads or predicts private OP-TEE state.
"""
from __future__ import annotations

import hashlib
from typing import Any


CARD = "GP131-TEE_DigestUpdate-accumulate"
SHA256 = 0x50000004
DIGEST_MODE = 5
EXPECTED_HASH = hashlib.sha256(b"abcd").hexdigest()
PATTERN = (
    ("op_alloc", None),
    ("digest_update", "6162"),
    ("digest_update", "6364"),
    ("digest_final", ""),
)


def _validate(binding: Any, steps: Any) -> int:
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != CARD
            or binding.get("api") != "TEE_DigestUpdate"
            or binding.get("template") != "data_relation"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("digest accumulation: unreviewed GP card binding")
    slot = binding.get("watched_slot")
    if type(slot) is not int or slot < 0:
        raise ValueError("digest accumulation: watched operation slot required")
    if not isinstance(steps, list) or not steps:
        raise ValueError("digest accumulation: nonempty call sequence required")
    return slot


def _matches(steps: list[dict], start: int, slot: int) -> bool:
    if start + len(PATTERN) > len(steps):
        return False
    for offset, (op, data) in enumerate(PATTERN):
        step = steps[start + offset]
        if (not isinstance(step, dict) or step.get("op") != op
                or type(step.get("slot")) is not int or step["slot"] != slot):
            return False
        if data is not None and step.get("data_hex") != data:
            return False
    alloc, _, _, final = steps[start:start + len(PATTERN)]
    return (
        alloc.get("algorithm") == SHA256
        and alloc.get("mode") == DIGEST_MODE
        and alloc.get("bits") == 0
        and final.get("hash_capacity") == 32
    )


def _observation(observations: list[dict], index: int) -> dict | None:
    if index >= len(observations):
        return None
    item = observations[index]
    return item if isinstance(item, dict) else None


def _returned(item: dict | None, code: int | None) -> bool:
    return (item is not None and item.get("outcome") == "return"
            and item.get("api_result") == code)


def _issue(protocol: dict, index: int, clause: str, expected: Any,
           actual: Any) -> None:
    protocol["issues"].append({"step": index, "field": clause,
                               "expected": expected, "actual": actual})


def _check_response(protocol: dict, observations: list[dict], index: int,
                    clause: str, code: int | None) -> bool:
    item = _observation(observations, index)
    if item is None:
        protocol["incomplete"] = True
        _issue(protocol, index, clause, {"outcome": "return", "api_result": code},
               "missing observation")
        return False
    if not _returned(item, code):
        protocol["failed"] = True
        _issue(protocol, index, clause, {"outcome": "return", "api_result": code},
               {"outcome": item.get("outcome"), "api_result": item.get("api_result")})
        return False
    return True


def _check_hash(protocol: dict, observations: list[dict], index: int,
                clause: str) -> None:
    if not _check_response(protocol, observations, index, clause, 0):
        return
    item = observations[index]
    outputs = item.get("outputs") if isinstance(item.get("outputs"), dict) else {}
    length = outputs.get("hashLen")
    if length != 32:
        protocol["failed"] = True
        _issue(protocol, index, f"{clause}.hashLen", 32, length)
    digest = outputs.get("hashHex")
    if digest != EXPECTED_HASH:
        protocol["failed"] = True
        _issue(protocol, index, f"{clause}.hashHex", EXPECTED_HASH, digest)


def assess_digest_accumulate(binding: dict, steps: list[dict],
                             observations: list[dict], mask: int = 0x7F,
                             capture_error: str | None = None) -> dict:
    """Check two ordered Update calls and final SHA-256 of their concatenation.

    observations are compare.py's normalized public record projection plus
    its separately validated raw hashHex fields on successful DigestDoFinal.
    """
    del mask
    slot = _validate(binding, steps)
    result = {
        **{key: binding[key] for key in ("template", "api", "source_case_id",
                                          "instance_id") if key in binding},
        "watched_slot": slot,
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [],
        "unbound_clauses": [
            "non-SHA-256 algorithms and larger messages",
            "empty Update chunks",
            "public operationState initial-to-active transition",
            "equivalence of alternative chunk partitions",
            "algorithm maximum input-length boundary",
            "extracting state and hardware failures",
        ],
    }
    for start in range(len(steps) - len(PATTERN) + 1):
        if not _matches(steps, start, slot):
            continue
        alloc = _observation(observations, start)
        if not _returned(alloc, 0):
            continue  # The required live SHA-256 operation was not established.
        witness = {"allocate": start, "first_chunk": start + 1,
                   "second_chunk": start + 2, "final": start + 3}
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": witness, "failed": False,
                    "incomplete": False}
        result["protocols"].append(protocol)

        # Both void Update calls must return. Their bytes and order are
        # fixed by the witnessed Profile path, not by expected Maude hashes.
        for offset in (1, 2):
            _check_response(protocol, observations, start + offset,
                            "ordered_update_void_return", None)

        _check_hash(protocol, observations, start + 3,
                    "ordered_accumulated_digest")

        protocol["exercise"] = ("achieved" if _observation(observations, start + 3)
                                is not None else "unknown")
        protocol["status"] = ("fail" if protocol.pop("failed") else
                              "inconclusive" if protocol.pop("incomplete") else "pass")
        # Ensure both private bookkeeping keys are omitted even on failure.
        protocol.pop("incomplete", None)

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
        result["reason"] = "no_successfully_allocated_SHA256_two_update_protocol"
    return result
