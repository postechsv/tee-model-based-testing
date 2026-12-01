"""Scoped public check for GP 1.3.1 §6.2.5 keyed ResetOperation.

The checker observes TEE_GetOperationInfo before/after reset on an AES-CBC
operation successfully configured with a known AES-128 key. It certifies the
public key configuration and normal return only. Equality of secret key bytes
requires a separate functional cipher probe and remains explicitly unbound.
"""
from __future__ import annotations

from typing import Any


RESET_CARD = "GP131-TEE_ResetOperation-reset_preserves_keys"
AES_TYPE = 0xA0000010
AES_CBC_NOPAD = 0x10000110
HANDLE_INITIALIZED = 0x00020000
HANDLE_KEY_SET = 0x00040000
HANDLE_EXPECT_TWO_KEYS = 0x00080000
HANDLE_EXTRACTING = 0x00100000
DEFINED_FLAGS = (HANDLE_INITIALIZED | HANDLE_KEY_SET |
                 HANDLE_EXPECT_TWO_KEYS | HANDLE_EXTRACTING)
INFO_FIELDS = ("algorithm", "operationClass", "mode", "maxKeySize",
               "keySize", "requiredKeyUsage")


def _validate(binding: Any, steps: Any) -> int:
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != RESET_CARD
            or binding.get("api") != "TEE_ResetOperation"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise ValueError("reset: unsupported GP card or unreviewed scope")
    watch = binding.get("watched_slot")
    if type(watch) is not int or watch < 0:
        raise ValueError("reset: watched_slot must identify a live operation")
    if not isinstance(steps, list) or not steps:
        raise ValueError("reset: nonempty API call sequence required")
    allowed = {"alloc", "populate", "reset", "free", "op_alloc", "op_set_key",
               "op_info", "op_reset", "op_free"}
    for index, step in enumerate(steps):
        if not isinstance(step, dict) or step.get("op") not in allowed:
            raise ValueError(f"reset step {index}: call outside scoped AES-CBC fixture")
        op = step["op"]
        if op.startswith("op_") and step.get("slot") != watch:
            raise ValueError(f"reset step {index}: operation slot outside binding")
        if op == "op_alloc" and (step.get("algorithm") != AES_CBC_NOPAD
                                   or step.get("mode") != 0
                                   or step.get("bits") != 128):
            raise ValueError(f"reset step {index}: AES-CBC encrypt/128 is required")
        if op == "alloc" and (step.get("object_type") != AES_TYPE
                                or step.get("bits") != 128):
            raise ValueError(f"reset step {index}: AES-128 key container required")
        if op == "populate":
            value = step.get("key_hex")
            if not isinstance(value, str) or len(value) != 32:
                raise ValueError(f"reset step {index}: known 128-bit key required")
            try:
                bytes.fromhex(value)
            except ValueError as error:
                raise ValueError(f"reset step {index}: invalid key bytes") from error
        if op == "op_set_key" and (type(step.get("key_slot")) is not int
                                    or step["key_slot"] < 0):
            raise ValueError(f"reset step {index}: a live key reference is required")
    return watch


def _response(observations: list[dict], index: int) -> dict | None:
    if index >= len(observations):
        return None
    response = observations[index]
    return response if isinstance(response, dict) else None


def _returned(observation: dict | None, code: int | None) -> bool:
    return (observation is not None and observation.get("outcome") == "return"
            and observation.get("invoke_result", 0) == 0
            and observation.get("api_result") == code)


def _info(observation: dict | None) -> dict[str, int] | None:
    if not _returned(observation, None):
        return None
    outputs = observation.get("outputs")
    if (not isinstance(outputs, dict) or
            any(type(outputs.get(field)) is not int for field in
                (*INFO_FIELDS, "handleState"))):
        return None
    return {field: outputs[field] for field in (*INFO_FIELDS, "handleState")}


def _assessment(binding: dict) -> dict:
    return {
        **{key: binding[key] for key in ("template", "api", "source_case_id",
                                         "instance_id") if key in binding},
        "watched_slot": binding["watched_slot"],
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [],
        "unbound_clauses": ["equality of secret key material",
                             "functional cipher behavior after reset",
                             "other algorithms, modes, key sizes and active-state reset"],
    }


def _finish(result: dict, capture_error: str | None) -> dict:
    protocols = result["protocols"]
    if protocols:
        failures = [p for p in protocols if p["status"] == "fail"]
        incomplete = [p for p in protocols if p["status"] == "inconclusive"]
        result["applicability"] = "established"
        result["exercise"] = ("achieved" if any(p["exercise"] == "achieved" for p in protocols)
                              else "unknown")
        result["status"] = ("fail" if failures else "inconclusive"
                            if incomplete or capture_error else "pass")
        selected = failures[0] if failures else incomplete[0] if incomplete else protocols[-1]
        result["witness_indices"] = selected["witness_indices"]
        result["issues"] = [{**issue, "protocol_index": number}
                            for number, p in enumerate(protocols) for issue in p["issues"]]
        result["protocol_counts"] = {
            "applicable": len(protocols),
            "completed": sum(p["exercise"] == "achieved" for p in protocols),
            "passed": sum(p["status"] == "pass" for p in protocols),
            "failed": len(failures), "incomplete": len(incomplete),
        }
        if capture_error:
            result["issues"].append({"field": "observation", "message": capture_error})
    elif capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown",
                       "status": "inconclusive"})
        result["issues"] = [{"field": "observation", "message": capture_error}]
    else:
        result["reason"] = "no_successfully_keyed_ResetOperation_Info_protocol"
    return result


def _issue(protocol: dict, step: int, field: str, expected: Any,
           actual: Any, message: str) -> None:
    protocol["issues"].append({"step": step, "field": field,
                               "expected": expected, "actual": actual,
                               "message": message})


def _populated_live_key(steps: list[dict], observations: list[dict],
                        before: int, key_slot: int) -> bool:
    """Track the selected object's public allocate/populate lifecycle.

    A successful Populate on a different object, or one followed by a free,
    reset, or reallocation of this slot, cannot establish the fixture.
    """
    live = False
    populated = False
    for index, step in enumerate(steps[:before]):
        if step.get("slot") != key_slot:
            continue
        op = step["op"]
        if op == "alloc":
            live = _returned(_response(observations, index), 0)
            populated = False
        elif op == "populate":
            populated = live and _returned(_response(observations, index), 0)
        elif op == "reset":
            populated = False
        elif op == "free":
            live = False
            populated = False
    return live and populated


def assess_reset_operation_keyed(binding: dict, steps: list[dict],
                                 observations: list[dict], mask: int = 0x7F,
                                 capture_error: str | None = None) -> dict:
    """Check normal keyed reset and its public key configuration projection."""
    del mask
    watch = _validate(binding, steps)
    result = _assessment(binding)
    for index, step in enumerate(steps):
        if step["op"] != "op_reset" or step["slot"] != watch or index < 2:
            continue
        set_key_index, before_index, after_index = index - 2, index - 1, index + 1
        if (steps[set_key_index]["op"] != "op_set_key"
                or steps[set_key_index]["slot"] != watch
                or steps[before_index]["op"] != "op_info"
                or steps[before_index]["slot"] != watch
                or not _returned(_response(observations, set_key_index), 0)):
            continue
        key_slot = steps[set_key_index]["key_slot"]
        if not _populated_live_key(steps, observations, set_key_index, key_slot):
            continue
        before = _info(_response(observations, before_index))
        if (before is None or before["algorithm"] != AES_CBC_NOPAD
                or before["operationClass"] != 1 or before["mode"] != 0
                or before["maxKeySize"] != 128 or before["keySize"] != 128
                or not before["handleState"] & HANDLE_KEY_SET):
            continue
        protocol = {
            "applicability": "established", "exercise": "unknown",
            "status": "inconclusive", "issues": [],
            "witness_indices": {"set_key": set_key_index, "key_slot": key_slot,
                                "before_info": before_index,
                                "reset": index, "after_info": after_index
                                if after_index < len(steps) else None},
        }
        result["protocols"].append(protocol)
        reset = _response(observations, index)
        if reset is None:
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "ResetOperation response missing"})
            continue
        protocol["exercise"] = "achieved"
        if not _returned(reset, None):
            protocol["status"] = "fail"
            _issue(protocol, index, "reset_response", {"outcome": "return", "api_result": None},
                   reset, "Keyed ResetOperation must return normally")
            continue
        if (after_index >= len(steps) or steps[after_index]["op"] != "op_info"
                or steps[after_index]["slot"] != watch):
            protocol["issues"].append({"field": "after_info",
                                       "message": "Immediate post-reset Info probe missing"})
            continue
        after_response = _response(observations, after_index)
        if after_response is None:
            protocol["issues"].append({"step": after_index, "field": "observation",
                                       "message": "Post-reset operation Info missing"})
            continue
        after = _info(after_response)
        if after is None:
            protocol["status"] = "fail"
            _issue(protocol, after_index, "after_info", "normal complete Info",
                   after_response, "The operation must remain publicly queryable")
            continue
        protocol["status"] = "pass"
        for field in INFO_FIELDS:
            if after[field] != before[field]:
                protocol["status"] = "fail"
                _issue(protocol, after_index, f"outputs.{field}", before[field],
                       after[field], "Reset changed the public key configuration")
        expected_flags = before["handleState"] & DEFINED_FLAGS
        actual_flags = after["handleState"] & DEFINED_FLAGS
        if actual_flags != expected_flags:
            protocol["status"] = "fail"
            _issue(protocol, after_index, "outputs.handleState", expected_flags,
                   actual_flags, "Reset changed the public operation handle flags")
    return _finish(result, capture_error)
