"""Derived GP 5.6.6+5.6.4 relation: destination material survives source free.

GP 5.6.6 equates the destination effect of CopyObjectAttributes1 to Populate,
using the source object's attributes. GP 5.6.4 states Populate copies input
attributes. This checker applies that inferred relation to one AES fixture;
it does not promote an unstructured source card into full coverage.
"""
from __future__ import annotations

from typing import Any


DERIVED = "DERIVED-GP131-TEE_CopyObjectAttributes1-material_after_source_free"
AES_TYPE = 0xA0000010
SECRET_VALUE = 0xC0000000


class InputError(ValueError):
    pass


def validate_copy_material_binding(binding: Any, steps: list[dict], context: str) -> dict:
    if (not isinstance(binding, dict) or binding.get("source_case_id") != DERIVED
            or binding.get("api") != "TEE_CopyObjectAttributes1"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise InputError(f"{context}: unsupported derived copy-material binding")
    src, dst = binding.get("actor_slot"), binding.get("watched_slot")
    if (type(src) is not int or type(dst) is not int or src < 0 or dst < 0
            or src == dst or not isinstance(steps, list) or len(steps) != 6):
        raise InputError(f"{context}: distinct source and destination in six-call fixture required")
    expected = (
        {"op": "alloc", "slot": src, "object_type": AES_TYPE, "bits": 128},
        {"op": "populate", "slot": src},
        {"op": "alloc", "slot": dst, "object_type": AES_TYPE, "bits": 128},
        {"op": "copy_attrs", "slot": dst, "src_slot": src},
        {"op": "free", "slot": src},
        {"op": "get_attr", "slot": dst, "attribute_id": SECRET_VALUE},
    )
    for index, (step, target) in enumerate(zip(steps, expected)):
        if any(step.get(field) != value for field, value in target.items()):
            raise InputError(f"{context}[{index}]: expected source Populate, Copy, Free, destination read")
    key = steps[1].get("key_hex")
    if (not isinstance(key, str) or len(key) != 32
            or any(char not in "0123456789abcdef" for char in key)):
        raise InputError(f"{context}: exact AES-128 source bytes required")
    return binding


def assess_copy_material(binding: dict, steps: list[dict], observations: list[dict],
                         mask: int = 0x7F, capture_error: str | None = None) -> dict:
    validate_copy_material_binding(binding, steps, "requirement")
    result = {
        "template": "derived_relation", "api": binding["api"],
        "source_case_id": binding["source_case_id"],
        "source_case_ids": binding["source_case_ids"],
        "instance_id": binding["instance_id"],
        "actor_slot": binding["actor_slot"], "watched_slot": binding["watched_slot"],
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [], "unbound_clauses": [
            "other object types", "persistent source", "keypair subtype copies",
            "other source mutation forms", "whole unstructured CopyObjectAttributes1 source card"],
        "inference": "GP §5.6.6 destination-as-Populate + GP §5.6.4 attribute copy",
    }
    if capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown",
                       "status": "inconclusive", "issues": [
                           {"field": "observation", "message": capture_error}]})
        return result
    if not observations or observations[0].get("api_result") != 0:
        return result
    result["applicability"] = "established"
    result["witness_indices"] = {"source_allocation": 0, "populate": 1,
                                 "destination_allocation": 2, "copy": 3,
                                 "source_free": 4, "destination_read": 5}
    if len(observations) < 6:
        result.update({"exercise": "unknown", "status": "inconclusive",
                       "issues": [{"field": "observation", "message": "six-call observation incomplete"}]})
        return result
    result["exercise"] = "achieved"
    issues = result["issues"]
    for index in (0, 1, 2, 3, 5):
        row = observations[index]
        if row.get("outcome") != "return" or row.get("api_result") != 0:
            issues.append({"step": index, "field": "api_result", "expected": 0,
                           "actual": row.get("api_result")})
    if observations[4].get("outcome") != "return":
        issues.append({"step": 4, "field": "outcome", "expected": "return",
                       "actual": observations[4].get("outcome")})
    output = observations[5].get("outputs", {})
    for field, wanted in (("attributeLength", 16),
                          ("attributeHex", steps[1]["key_hex"])):
        if output.get(field) != wanted:
            issues.append({"step": 5, "field": f"outputs.{field}",
                           "expected": wanted, "actual": output.get(field),
                           "message": "destination material must survive source release"})
    result["status"] = "fail" if issues else "pass"
    result["protocols"] = [{"applicability": "established", "exercise": "achieved",
                            "status": result["status"], "issues": issues,
                            "witness_indices": result["witness_indices"]}]
    return result
