"""Independent GP 5.6.4 checker for caller attribute buffer copy semantics.

The Maude model carries the existing sizedAttrVal material identity. This
checker reads only the concrete suite and CA/TA results. Its exact byte and
length assertion is a GP requirement check, not a Maude attrContentSize claim.
"""
from __future__ import annotations

from typing import Any


CARD = "GP131-TEE_PopulateTransientObject-populate_copies_material"
AES_TYPE = 0xA0000010
SECRET_VALUE = 0xC0000000


class InputError(ValueError):
    pass


def validate_populate_copy_binding(binding: Any, steps: list[dict], context: str) -> dict:
    if (not isinstance(binding, dict) or binding.get("source_case_id") != CARD
            or binding.get("api") != "TEE_PopulateTransientObject"
            or binding.get("template") != "state_transition"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise InputError(f"{context}: unsupported GP Populate copy binding")
    slot = binding.get("watched_slot")
    if type(slot) is not int or slot < 0:
        raise InputError(f"{context}: watched_slot must name an allocated object")
    if not isinstance(steps, list) or len(steps) != 3:
        raise InputError(f"{context}: bound fixture requires three API calls")
    alloc, populate, get_attr = steps
    if (alloc != {"op": "alloc", "object_type": AES_TYPE, "bits": 128, "slot": slot}
            or populate.get("op") != "populate" or populate.get("slot") != slot
            or populate.get("source_action") != "overwrite_release"
            or get_attr != {"op": "get_attr", "slot": slot,
                            "attribute_id": SECRET_VALUE}):
        raise InputError(f"{context}: expected AES-128 Alloc, flagged Populate, secret attribute read")
    key = populate.get("key_hex")
    if (not isinstance(key, str) or len(key) != 32
            or any(char not in "0123456789abcdef" for char in key)):
        raise InputError(f"{context}: exact AES-128 source bytes required")
    return binding


def assess_populate_copy(binding: dict, steps: list[dict], observations: list[dict],
                         mask: int = 0x7F, capture_error: str | None = None) -> dict:
    validate_populate_copy_binding(binding, steps, "requirement")
    result = {
        "template": binding["template"], "api": binding["api"],
        "source_case_id": binding["source_case_id"],
        "instance_id": binding["instance_id"],
        "watched_slot": binding["watched_slot"],
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [],
        "unbound_clauses": ["other object types", "other attribute layouts",
                            "persistent objects", "overwrite-only/free-only partitions"],
    }
    if capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown",
                       "status": "inconclusive", "issues": [
                           {"field": "observation", "message": capture_error}]})
        return result
    if not observations:
        return result
    allocation = observations[0]
    if allocation.get("outcome") != "return" or allocation.get("api_result") != 0:
        return result
    result["applicability"] = "established"
    result["witness_indices"] = {"allocation": 0, "populate": 1,
                                 "source_action": 1, "attribute_read": 2}
    if len(observations) < 2:
        result.update({"exercise": "unknown", "status": "inconclusive",
                       "issues": [{"step": 1, "field": "observation",
                                   "message": "Populate response missing"}]})
        return result
    populate = observations[1]
    result["exercise"] = "achieved"
    issues = result["issues"]
    if populate.get("outcome") != "return" or populate.get("api_result") != 0:
        issues.append({"step": 1, "field": "api_result", "expected": 0,
                       "actual": populate.get("api_result"),
                       "message": "valid Populate must succeed"})
        result["status"] = "fail"
        return result
    if populate.get("outputs", {}).get("sourceActionDone") is not True:
        result["status"] = "inconclusive"
        issues.append({"step": 1, "field": "sourceActionDone",
                       "message": "tester-side overwrite and release were not confirmed"})
        return result
    if len(observations) < 3:
        result["status"] = "fail" if issues else "inconclusive"
        issues.append({"step": 2, "field": "observation",
                       "message": "post-mutation GetObjectBufferAttribute missing"})
        return result
    read = observations[2]
    if read.get("outcome") != "return" or read.get("api_result") != 0:
        issues.append({"step": 2, "field": "api_result", "expected": 0,
                       "actual": read.get("api_result"),
                       "message": "extractable populated SECRET_VALUE must be returned"})
    output = read.get("outputs", {})
    for field, wanted in (("attributeLength", 16),
                          ("attributeHex", steps[1]["key_hex"])):
        if output.get(field) != wanted:
            issues.append({"step": 2, "field": f"outputs.{field}",
                           "expected": wanted, "actual": output.get(field),
                           "message": "attribute must retain original caller bytes and length"})
    result["status"] = "fail" if issues else "pass"
    result["protocols"] = [{"applicability": "established", "exercise": "achieved",
                            "status": result["status"], "issues": issues,
                            "witness_indices": result["witness_indices"]}]
    return result
