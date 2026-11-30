"""Public-observation GP checks for CloseObject(NULL) and AES GenerateKey.

The GP system model is not imported.  GenerateKey is bound only to its success
return because the current model represents generated material symbolically;
this checker never claims to have observed random bytes or internal state.
"""
from __future__ import annotations

from typing import Any


AES_TYPE = 0xA0000010
INFO_FIELDS = ("objectType", "maxObjectSize", "objectSize", "objectUsage",
               "dataSize", "dataPosition")
CLOSE_CARD = "GP131-TEE_CloseObject-null_noop"
GENERATE_CARD = "GP131-TEE_GenerateKey-random_material_initializes"


class InputError(ValueError):
    """Invalid scoped card binding or call sequence."""


def _validate(binding: Any, steps: list[dict], context: str, card_id: str,
              api: str, template: str) -> int:
    if not isinstance(binding, dict):
        raise InputError(f"{context}: requirement binding must be an object")
    if (binding.get("source_case_id") != card_id or binding.get("api") != api
            or binding.get("template") != template
            or binding.get("instance_id") != f"GP131-INSTANCE::{api}::{template}"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise InputError(f"{context}: unsupported GP card or scope")
    watch = binding.get("watched_slot")
    if type(watch) is not int or watch < 0:
        raise InputError(f"{context}: watched_slot must name a non-NULL handle")
    if not isinstance(steps, list) or not steps:
        raise InputError(f"{context}: nonempty calls required")
    return watch


def validate_close_null_binding(binding: Any, steps: list[dict], context: str) -> dict:
    watch = _validate(binding, steps, context, CLOSE_CARD, "TEE_CloseObject",
                      "resource_lifecycle")
    for index, action in enumerate(steps):
        if (not isinstance(action, dict) or action.get("op") not in
                {"alloc", "info", "restrict", "close_object"}):
            raise InputError(f"{context}[{index}]: unsupported Close fixture call")
        slot = action.get("slot")
        if type(slot) is not int or slot not in {-1, watch}:
            raise InputError(f"{context}[{index}]: slot outside watched object/NULL")
        if action["op"] == "close_object" and slot != -1:
            raise InputError(f"{context}[{index}]: this card concerns only explicit NULL")
        if action["op"] == "alloc" and (slot != watch or
                action.get("object_type") != AES_TYPE or action.get("bits") not in {128, 192, 256}):
            raise InputError(f"{context}[{index}]: live AES container required")
        if action["op"] == "restrict" and (slot != watch or
                type(action.get("usage")) is not int or not 0 <= action["usage"] <= 0x7F):
            raise InputError(f"{context}[{index}]: literal GP usage mask required")
        if action["op"] == "info" and slot != watch:
            raise InputError(f"{context}[{index}]: only watched Info probes are bound")
    return binding


def validate_generate_key_binding(binding: Any, steps: list[dict], context: str) -> dict:
    watch = _validate(binding, steps, context, GENERATE_CARD, "TEE_GenerateKey",
                      "state_transition")
    for index, action in enumerate(steps):
        if not isinstance(action, dict) or action.get("op") not in {"alloc", "generate_key"}:
            raise InputError(f"{context}[{index}]: only fresh AES allocation and GenerateKey are bound")
        if type(action.get("slot")) is not int or action["slot"] != watch:
            raise InputError(f"{context}[{index}]: call uses a different handle")
        if action["op"] == "alloc" and (action.get("object_type") != AES_TYPE
                                        or action.get("bits") != 128):
            raise InputError(f"{context}[{index}]: AES-128 allocation required")
        if action["op"] == "generate_key" and (action.get("bits") != 128
                                                or action.get("params") not in (None, [])):
            raise InputError(f"{context}[{index}]: AES-128 GenerateKey with no params required")
    return binding


def _result(binding: dict, unbound: list[str]) -> dict:
    return {"template": binding["template"], "api": binding["api"],
            "source_case_id": binding["source_case_id"],
            "instance_id": binding["instance_id"],
            "watched_slot": binding["watched_slot"],
            "binding_status": "partial_binding", "scope": binding["scope"],
            "applicability": "not_established", "exercise": "missed",
            "status": "not_applicable", "issues": [], "witness_indices": None,
            "protocols": [], "unbound_clauses": unbound}


def _finish(result: dict, capture_error: str | None, reason: str) -> dict:
    protocols = result["protocols"]
    if not protocols:
        if capture_error:
            result.update({"applicability": "unknown", "exercise": "unknown",
                           "status": "inconclusive",
                           "issues": [{"field": "observation", "message": capture_error}]})
        else:
            result["reason"] = reason
        return result
    failures = [p for p in protocols if p["status"] == "fail"]
    incomplete = [p for p in protocols if p["status"] == "inconclusive"]
    result["applicability"] = "established"
    result["exercise"] = "achieved" if any(p["exercise"] == "achieved" for p in protocols) else "unknown"
    result["status"] = "fail" if failures else "inconclusive" if incomplete or capture_error else "pass"
    selected = failures[0] if failures else incomplete[0] if incomplete else protocols[-1]
    result["witness_indices"] = selected["witness_indices"]
    result["issues"] = [{**issue, "protocol_index": number}
                        for number, p in enumerate(protocols) for issue in p["issues"]]
    result["protocol_counts"] = {"applicable": len(protocols),
                                 "completed": sum(p["exercise"] == "achieved" for p in protocols),
                                 "passed": sum(p["status"] == "pass" for p in protocols),
                                 "failed": len(failures), "incomplete": len(incomplete)}
    if capture_error:
        result["issues"].append({"field": "observation", "message": capture_error})
    return result


def _responded(observation: dict, code: int | None) -> bool:
    return observation.get("outcome") == "return" and observation.get("api_result") == code


def _info(observation: dict) -> dict | None:
    if not _responded(observation, 0):
        return None
    outputs = observation.get("outputs")
    if (not isinstance(outputs, dict) or
            any(field not in outputs for field in INFO_FIELDS) or
            outputs["objectType"] != AES_TYPE):
        return None
    return outputs


def assess_close_null(binding: dict, steps: list[dict], observations: list[dict],
                      mask: int = 0x7F, capture_error: str | None = None) -> dict:
    """Assert void return and unchanged *public* state of another live object."""
    validate_close_null_binding(binding, steps, "requirement")
    result = _result(binding, ["unobserved global state", "secret attributes and memory",
                               "storage state", "reserved usage bits"])
    watch = binding["watched_slot"]
    for index, action in enumerate(steps):
        if action["op"] != "close_object" or action["slot"] != -1:
            continue
        if index < 1 or index - 1 >= len(observations):
            continue
        if steps[index - 1]["op"] != "info" or steps[index - 1]["slot"] != watch:
            continue
        before = _info(observations[index - 1])
        if before is None:
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"before_info": index - 1, "null_close": index,
                                        "after_info": None}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "NULL Close response missing"})
            continue
        protocol["exercise"] = "achieved"
        response = observations[index]
        if not _responded(response, None):
            protocol["status"] = "fail"
            protocol["issues"].append({"step": index, "field": "null_close_response",
                "expected": {"outcome": "return", "api_result": None}, "actual": response,
                "message": "CloseObject(NULL) must return normally"})
            continue
        next_index = index + 1
        if (next_index >= len(steps) or steps[next_index]["op"] != "info"
                or steps[next_index]["slot"] != watch or next_index >= len(observations)):
            protocol["issues"].append({"field": "after_info",
                                       "message": "Immediate watched Info probe missing"})
            continue
        protocol["witness_indices"]["after_info"] = next_index
        after = _info(observations[next_index])
        if after is None:
            protocol["status"] = "fail"
            protocol["issues"].append({"step": next_index, "field": "after_info_response",
                "expected": "successful object information", "actual": observations[next_index],
                "message": "The separate watched object must remain observable"})
            continue
        protocol["status"] = "pass"
        for field in INFO_FIELDS:
            expected, actual = before[field], after[field]
            if field == "objectUsage":
                expected &= mask
                actual &= mask
            if actual != expected:
                protocol["status"] = "fail"
                protocol["issues"].append({"step": next_index, "field": f"outputs.{field}",
                    "expected": expected, "actual": after[field],
                    "message": "CloseObject(NULL) changed watched public metadata"})
    return _finish(result, capture_error, "no_live_watched_NULL_Close_protocol")


def assess_generate_key(binding: dict, steps: list[dict], observations: list[dict],
                        mask: int = 0x7F, capture_error: str | None = None) -> dict:
    """Assert only the supported AES-128 GenerateKey success response."""
    validate_generate_key_binding(binding, steps, "requirement")
    result = _result(binding, ["generated key bytes", "initialized post-state",
                               "generated key size", "non-AES object types"])
    watch = binding["watched_slot"]
    freshly_allocated = False
    for index, action in enumerate(steps):
        if action["op"] == "alloc":
            if index < len(observations) and _responded(observations[index], 0):
                freshly_allocated = True
            continue
        if action["op"] != "generate_key" or action["slot"] != watch or not freshly_allocated:
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"generate_key": index}}
        result["protocols"].append(protocol)
        freshly_allocated = False
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "GenerateKey response missing"})
            continue
        protocol["exercise"] = "achieved"
        response = observations[index]
        protocol["status"] = "pass" if _responded(response, 0) else "fail"
        if protocol["status"] == "fail":
            protocol["issues"].append({"step": index, "field": "generate_key_response",
                "expected": {"outcome": "return", "api_result": 0}, "actual": response,
                "message": "Valid AES-128 GenerateKey must return TEE_SUCCESS"})
    return _finish(result, capture_error, "no_fresh_AES_128_GenerateKey_protocol")
