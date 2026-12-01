#!/usr/bin/env python3
"""Independent GP 1.3.1 oracle for three isolated source-backed Panic cases.

Only actual public CA/TA observations establish a prerequisite.  The Maude
prediction is not read here.  Each card is exercised in a fresh TA instance;
the source obligations' other invalid states and handle classes stay unbound.
"""
from __future__ import annotations

from typing import Any


CARDS = {
    "GP131-TEE_GenerateKey-not_uninitialized_transient":
        ("TEE_GenerateKey", "generate-key-repeated"),
    "GP131-TEE_GenerateKey-unsupported_or_excessive_keysize":
        ("TEE_GenerateKey", "generate-key-oversized"),
    "GP131-TEE_ResetOperation-invalid_or_key_unset":
        ("TEE_ResetOperation", "operation-reset-unkeyed"),
}
AES_TYPE = 0xA0000010
AES_CBC_NOPAD = 0x10000110


def _successful(observation: Any) -> bool:
    return (isinstance(observation, dict)
            and observation.get("outcome") == "return"
            and observation.get("api_result") == 0)


def _matching_alloc(step: dict, slot: int) -> bool:
    return (step.get("op") == "alloc" and step.get("slot") == slot
            and step.get("object_type") == AES_TYPE and step.get("bits") == 128)


def _matching_generate(step: dict, slot: int, bits: int) -> bool:
    return (step.get("op") == "generate_key" and step.get("slot") == slot
            and step.get("bits") == bits)


def _matching_operation_alloc(step: dict, slot: int) -> bool:
    return (step.get("op") == "op_alloc" and step.get("slot") == slot
            and step.get("algorithm") == AES_CBC_NOPAD
            and step.get("mode") == 0 and step.get("bits") == 128)


def _candidate(card: str, steps: list[dict], observations: list[dict],
               index: int) -> dict[str, int] | None:
    step = steps[index]
    slot = step.get("slot")
    if card == "GP131-TEE_GenerateKey-not_uninitialized_transient":
        if (index < 2 or type(slot) is not int or slot < 0
                or not _matching_generate(step, slot, 128)
                or not _matching_alloc(steps[index - 2], slot)
                or not _matching_generate(steps[index - 1], slot, 128)
                or index - 1 >= len(observations)
                or not _successful(observations[index - 2])
                or not _successful(observations[index - 1])):
            return None
        return {"allocation": index - 2, "first_generate": index - 1,
                "violating_call": index}
    if card == "GP131-TEE_GenerateKey-unsupported_or_excessive_keysize":
        if (index < 1 or type(slot) is not int or slot < 0
                or not _matching_generate(step, slot, 256)
                or not _matching_alloc(steps[index - 1], slot)
                or index - 1 >= len(observations)
                or not _successful(observations[index - 1])):
            return None
        return {"allocation": index - 1, "violating_call": index}
    if card == "GP131-TEE_ResetOperation-invalid_or_key_unset":
        if (index < 1 or type(slot) is not int or slot < 0
                or step.get("op") != "op_reset"
                or not _matching_operation_alloc(steps[index - 1], slot)
                or index - 1 >= len(observations)
                or not _successful(observations[index - 1])):
            return None
        return {"operation_allocation": index - 1, "violating_call": index}
    return None


def assess_source_panic(binding: dict, steps: list[dict],
                        observations: list[dict], mask: int = 0x7F,
                        capture_error: str | None = None) -> dict:
    """Require the specific GP Panic after an actually established fixture."""
    del mask
    card = binding.get("source_case_id") if isinstance(binding, dict) else None
    expected = CARDS.get(card)
    if (expected is None or binding.get("api") != expected[0]
            or binding.get("template") != "terminal_response"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("unreviewed GP source Panic binding")
    result = {
        **{k: binding[k] for k in ("template", "api", "source_case_id",
                                      "instance_id") if k in binding},
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [],
        "unbound_clauses": binding["scope"].get("not_covered", []),
    }
    for index in range(len(steps)):
        witness = _candidate(card, steps, observations, index)
        if witness is None:
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": witness}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "Panic observation missing"})
            continue
        actual = observations[index]
        protocol["exercise"] = "achieved"
        # compare.py has already checked the raw TEEC TARGET_DEAD/TEE-origin
        # capture before normalizing this public observation.
        if isinstance(actual, dict) and actual.get("outcome") == "panic":
            protocol["status"] = "pass"
        else:
            protocol["status"] = "fail"
            protocol["issues"].append({
                "step": index, "field": "terminal_response",
                "expected": {"outcome": "panic"},
                "actual": actual,
                "message": "This isolated GP Panic condition must terminate the TA",
            })
    protocols = result["protocols"]
    if protocols:
        failed = [p for p in protocols if p["status"] == "fail"]
        incomplete = [p for p in protocols if p["status"] == "inconclusive"]
        result["applicability"] = "established"
        result["exercise"] = ("achieved" if any(p["exercise"] == "achieved"
                                              for p in protocols) else "unknown")
        result["status"] = ("fail" if failed else "inconclusive"
                            if incomplete or capture_error else "pass")
        result["witness_indices"] = (failed or incomplete or protocols)[0]["witness_indices"]
        result["issues"] = [{**issue, "protocol_index": i}
                            for i, p in enumerate(protocols) for issue in p["issues"]]
        result["protocol_counts"] = {
            "applicable": len(protocols),
            "completed": sum(p["exercise"] == "achieved" for p in protocols),
            "passed": sum(p["status"] == "pass" for p in protocols),
            "failed": len(failed), "incomplete": len(incomplete),
        }
    elif capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown",
                       "status": "inconclusive",
                       "issues": [{"field": "observation", "message": capture_error}]})
    else:
        result["reason"] = "reviewed_isolated_GP_Panic_fixture_not_established"
    return result
