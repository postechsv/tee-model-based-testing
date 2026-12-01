"""Independent GP 5.6.6 checks for the scoped AES CopyObjectAttributes1 fixture.

This module consumes only submitted calls and public OP-TEE observations.  It
does not import the Maude model or interpret the model's expected trace.  The
success monitor checks the visible size/usage relation; equality of secret key
bytes, public-key subtype copying, and persistent-stream behavior are outside
the present observation projection.
"""
from __future__ import annotations

from typing import Any


PREFIX = "GP131-TEE_CopyObjectAttributes1-"
BRANCHES = {
    PREFIX + "copy_attributes_and_usage": "success",
    PREFIX + "source_uninitialized": "source_uninitialized",
    PREFIX + "destination_initialized": "destination_initialized",
}
AES_TYPE = 0xA0000010
USAGE_MASK = 0x7F
INFO_FIELDS = ("objectType", "maxObjectSize", "objectSize", "objectUsage",
               "dataSize", "dataPosition")


class InputError(ValueError):
    """Malformed source binding or transport call sequence."""


def validate_copy_attrs_binding(binding: Any, steps: list[dict], context: str) -> dict:
    if not isinstance(binding, dict):
        raise InputError(f"{context}: copy-attributes binding must be an object")
    card_id = binding.get("source_case_id")
    branch = BRANCHES.get(card_id)
    expected_template = "state_transition" if branch == "success" else "terminal_response"
    if (branch is None or binding.get("api") != "TEE_CopyObjectAttributes1"
            or binding.get("template") != expected_template
            or binding.get("instance_id") !=
               f"GP131-INSTANCE::TEE_CopyObjectAttributes1::{expected_template}"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise InputError(f"{context}: unsupported GP 5.6.6 card or scope")
    src, dst = binding.get("source_slot"), binding.get("dest_slot")
    if (type(src) is not int or type(dst) is not int
            or src < 0 or dst < 0 or src == dst):
        raise InputError(f"{context}: source_slot and dest_slot must be distinct live slots")
    if not isinstance(steps, list) or not steps:
        raise InputError(f"{context}: nonempty steps required")
    supported = {"alloc", "info", "restrict", "reset", "free", "populate", "copy_attrs"}
    for index, action in enumerate(steps):
        if (not isinstance(action, dict) or action.get("op") not in supported
                or type(action.get("slot")) is not int):
            raise InputError(f"{context}[{index}]: invalid scoped object call")
        slot = action["slot"]
        if slot not in {src, dst}:
            raise InputError(f"{context}[{index}]: call outside the two declared objects")
        if action["op"] == "alloc" and (action.get("object_type") != AES_TYPE
                                        or action.get("bits") not in {128, 192, 256}):
            raise InputError(f"{context}[{index}]: AES-128/192/256 allocation required")
        if action["op"] == "restrict" and (type(action.get("usage")) is not int
                                           or not 0 <= action["usage"] <= USAGE_MASK):
            raise InputError(f"{context}[{index}]: literal GP usage mask required")
        if action["op"] == "populate":
            key = action.get("key_hex")
            if (not isinstance(key, str) or len(key) not in {32, 48, 64}
                    or any(c not in "0123456789abcdefABCDEF" for c in key)):
                raise InputError(f"{context}[{index}]: explicit 128/192/256-bit AES key required")
        if (action["op"] == "copy_attrs" and
                (action.get("slot") != dst or action.get("src_slot") != src)):
            raise InputError(f"{context}[{index}]: copy must use declared dest/source slots")
    return binding


def _returned(observation: dict, code: int | None) -> bool:
    return observation.get("outcome") == "return" and observation.get("api_result") == code


def _fixture_before(steps: list[dict], observations: list[dict], limit: int,
                    source_slot: int, dest_slot: int) -> tuple[dict[int, str | None],
                                                               dict[int, int], dict[int, int]]:
    """Reconstruct only states implied by successful *public* API calls.

    The result is deliberately not a private-object-state oracle.  In
    particular, an unsuccessful call does not establish initialization.
    """
    states: dict[int, str | None] = {source_slot: None, dest_slot: None}
    maximum: dict[int, int] = {}
    changed: dict[int, int] = {}
    for index, action in enumerate(steps[:limit]):
        if index >= len(observations):
            break
        observation = observations[index]
        if observation.get("outcome") == "panic":
            break
        op, slot = action["op"], action["slot"]
        if op == "alloc" and _returned(observation, 0):
            states[slot], maximum[slot], changed[slot] = "uninitialized", action["bits"], index
        elif op == "populate" and _returned(observation, 0) and states[slot] == "uninitialized":
            states[slot], changed[slot] = "initialized", index
        elif op == "copy_attrs" and _returned(observation, 0):
            states[slot], changed[slot] = "initialized", index
        elif op == "reset" and _returned(observation, None) and states[slot] is not None:
            states[slot], changed[slot] = "uninitialized", index
        elif op == "free" and _returned(observation, None):
            states[slot], changed[slot] = None, index
            maximum.pop(slot, None)
        elif op == "restrict" and _returned(observation, 0):
            changed[slot] = index
    return states, maximum, changed


def _latest_info(steps: list[dict], observations: list[dict], limit: int,
                 slot: int, after: int) -> tuple[int, dict] | None:
    for index in range(min(limit, len(observations)) - 1, after, -1):
        action, observation = steps[index], observations[index]
        if action["op"] == "info" and action["slot"] == slot and _returned(observation, 0):
            outputs = observation.get("outputs")
            if isinstance(outputs, dict) and all(field in outputs for field in INFO_FIELDS):
                return index, outputs
    return None


def _assessment(binding: dict) -> dict:
    return {
        "template": binding["template"], "api": binding["api"],
        "source_case_id": binding["source_case_id"],
        "instance_id": binding["instance_id"],
        "source_slot": binding["source_slot"], "dest_slot": binding["dest_slot"],
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [],
        "unbound_clauses": (["secret attribute byte equality", "public-key subtype copying",
                             "persistent source stream", "fault and recovery"]
                            if BRANCHES[binding["source_case_id"]] == "success" else
                            ["other invalid-handle, type and size conditions"]),
    }


def _issue(protocol: dict, index: int, field: str, expected: Any, actual: Any,
           message: str) -> None:
    protocol["status"] = "fail"
    protocol["issues"].append({"step": index, "field": field,
                               "expected": expected, "actual": actual,
                               "message": message})


def _finish(result: dict, capture_error: str | None) -> dict:
    protocols = result["protocols"]
    if not protocols:
        if capture_error:
            result.update({"applicability": "unknown", "exercise": "unknown",
                           "status": "inconclusive",
                           "issues": [{"field": "observation", "message": capture_error}]})
        else:
            result["reason"] = "no_applicable_copy_fixture"
        return result
    failures = [p for p in protocols if p["status"] == "fail"]
    incomplete = [p for p in protocols if p["status"] == "inconclusive"]
    result["applicability"] = "established"
    result["exercise"] = "achieved" if any(p["exercise"] == "achieved" for p in protocols) else "unknown"
    result["status"] = "fail" if failures else "inconclusive" if incomplete or capture_error else "pass"
    representative = failures[0] if failures else incomplete[0] if incomplete else protocols[-1]
    result["witness_indices"] = representative["witness_indices"]
    result["issues"] = [{**issue, "protocol_index": number}
                        for number, p in enumerate(protocols) for issue in p["issues"]]
    result["protocol_counts"] = {"applicable": len(protocols),
                                 "completed": sum(p["exercise"] == "achieved" for p in protocols),
                                 "passed": sum(p["status"] == "pass" for p in protocols),
                                 "failed": len(failures), "incomplete": len(incomplete)}
    if capture_error:
        result["issues"].append({"field": "observation", "message": capture_error})
    return result


def assess_copy_attrs(binding: dict, steps: list[dict], observations: list[dict],
                      mask: int = USAGE_MASK,
                      capture_error: str | None = None) -> dict:
    """Check one of three GP 5.6.6 branches against public observations."""
    validate_copy_attrs_binding(binding, steps, "requirement")
    result = _assessment(binding)
    branch = BRANCHES[binding["source_case_id"]]
    src, dst = binding["source_slot"], binding["dest_slot"]
    for index, action in enumerate(steps):
        if action["op"] != "copy_attrs":
            continue
        states, maximum, changed = _fixture_before(steps, observations, index, src, dst)
        if branch == "success":
            applicable = states[src] == "initialized" and states[dst] == "uninitialized"
        elif branch == "source_uninitialized":
            applicable = states[src] == states[dst] == "uninitialized"
        else:
            applicable = states[src] == states[dst] == "initialized"
        if not applicable or src not in maximum or dst not in maximum:
            continue
        before_src = before_dst = None
        if branch == "success":
            before_src = _latest_info(steps, observations, index, src, changed.get(src, -1))
            before_dst = _latest_info(steps, observations, index, dst, changed.get(dst, -1))
            if before_src is None or before_dst is None:
                # The call is applicable, but no public before/after relation
                # can be certified without both freshly recorded snapshots.
                probe_protocol = {"applicability": "established",
                    "exercise": "unknown", "status": "inconclusive", "issues": [
                        {"field": "before_info", "message": "Fresh source and destination Info probes required"}],
                    "witness_indices": {"copy": index, "source_info": None,
                                        "dest_info": None, "after_info": None}}
                result["protocols"].append(probe_protocol)
                if index < len(observations):
                    probe_protocol["exercise"] = "achieved"
                    if not _returned(observations[index], 0):
                        _issue(probe_protocol, index, "copy_response",
                               {"outcome": "return", "api_result": 0}, observations[index],
                               "Compatible initialized source to uninitialized destination must succeed")
                continue
            src_info, dst_info = before_src[1], before_dst[1]
            if (src_info["objectType"] != AES_TYPE or dst_info["objectType"] != AES_TYPE
                    or src_info["objectSize"] <= 0 or dst_info["objectSize"] != 0
                    or src_info["objectSize"] > dst_info["maxObjectSize"]):
                continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"copy": index,
                        "source_info": before_src[0] if before_src else None,
                        "dest_info": before_dst[0] if before_dst else None,
                        "after_info": None}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "Copy response missing"})
            continue
        response = observations[index]
        protocol["exercise"] = "achieved"
        if branch != "success":
            protocol["status"] = "pass" if response.get("outcome") == "panic" else "fail"
            if protocol["status"] == "fail":
                _issue(protocol, index, "copy_response", "panic", response,
                       "The isolated initialized-state violation requires TA Panic")
            continue
        protocol["status"] = "pass"
        if not _returned(response, 0):
            _issue(protocol, index, "copy_response", {"outcome": "return", "api_result": 0},
                   response, "Compatible initialized source to uninitialized destination must succeed")
            continue
        after_index = index + 1
        if (after_index >= len(steps) or steps[after_index]["op"] != "info"
                or steps[after_index]["slot"] != dst
                or after_index >= len(observations)):
            protocol["status"] = "inconclusive"
            protocol["issues"].append({"field": "after_info",
                                       "message": "Immediate post-copy destination Info probe missing"})
            continue
        after_observation = observations[after_index]
        if not _returned(after_observation, 0):
            _issue(protocol, after_index, "after_info_response",
                   {"outcome": "return", "api_result": 0}, after_observation,
                   "Destination must remain observable after successful Copy")
            continue
        after_info = after_observation.get("outputs")
        if not isinstance(after_info, dict) or any(field not in after_info for field in INFO_FIELDS):
            protocol["status"] = "inconclusive"
            protocol["issues"].append({"step": after_index, "field": "after_info",
                                       "message": "Destination Info output is incomplete"})
            continue
        protocol["witness_indices"]["after_info"] = after_index
        expected = {"objectType": dst_info["objectType"],
                    "maxObjectSize": dst_info["maxObjectSize"],
                    "objectSize": src_info["objectSize"],
                    "objectUsage": (dst_info["objectUsage"] & src_info["objectUsage"] & mask),
                    "dataSize": dst_info["dataSize"],
                    "dataPosition": dst_info["dataPosition"]}
        for field, value in expected.items():
            actual = after_info[field]
            if field == "objectUsage":
                actual &= mask
            if actual != value:
                _issue(protocol, after_index, f"outputs.{field}", value, after_info[field],
                       "Destination public metadata differs from the GP copy relation")
    return _finish(result, capture_error)
