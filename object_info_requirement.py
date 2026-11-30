"""GP 5.5.1 initial transient object information from public OP-TEE results.

Only the six fields exposed by the present CA/TA transport are checked. The
GP handleFlags field, reserved/high usage bits, post-initialization behavior,
and persistent objects remain outside this card binding. No Maude result or
private OP-TEE state is read by this checker.
"""
from __future__ import annotations

from typing import Any


CARD = "GP131-TEE_GetObjectInfo1-transient_information"
ALLOC_CARD = "GP131-TEE_AllocateTransientObject-allocate_initial_state"
AES_TYPE = 0xA0000010
INFO_FIELDS = ("objectType", "maxObjectSize", "objectSize", "objectUsage",
               "dataSize", "dataPosition")


class InputError(ValueError):
    """Malformed card binding or scope."""


def validate_object_info_initial_binding(binding: Any, steps: list[dict], context: str) -> dict:
    if (not isinstance(binding, dict) or binding.get("source_case_id") != CARD
            or binding.get("api") != "TEE_GetObjectInfo1"
            or binding.get("template") != "data_relation"
            or binding.get("instance_id") !=
               "GP131-INSTANCE::TEE_GetObjectInfo1::data_relation"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise InputError(f"{context}: unsupported GP GetObjectInfo1 initial-state binding")
    watch = binding.get("watched_slot")
    if type(watch) is not int or watch < 0:
        raise InputError(f"{context}: watched_slot must identify a live output binding")
    if not isinstance(steps, list) or not steps:
        raise InputError(f"{context}: nonempty calls required")
    for index, action in enumerate(steps):
        if (not isinstance(action, dict) or action.get("op") not in {"alloc", "info"}
                or type(action.get("slot")) is not int or action["slot"] != watch):
            raise InputError(f"{context}[{index}]: only watched AES Alloc and Info are bound")
        if action["op"] == "alloc" and (action.get("object_type") != AES_TYPE
                                        or action.get("bits") not in {128, 192, 256}):
            raise InputError(f"{context}[{index}]: AES-128/192/256 allocation required")
    return binding


def validate_allocate_initial_binding(binding: Any, steps: list[dict], context: str) -> dict:
    """Bind the AES success branch of GP 5.6.1 to a public Info probe."""
    if (not isinstance(binding, dict) or binding.get("source_case_id") != ALLOC_CARD
            or binding.get("api") != "TEE_AllocateTransientObject"
            or binding.get("template") != "resource_lifecycle"
            or binding.get("instance_id") !=
               "GP131-INSTANCE::TEE_AllocateTransientObject::resource_lifecycle"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise InputError(f"{context}: unsupported GP AllocateTransientObject initial-state binding")
    watch = binding.get("watched_slot")
    if type(watch) is not int or watch < 0:
        raise InputError(f"{context}: watched_slot must identify an allocation output")
    if not isinstance(steps, list) or not steps:
        raise InputError(f"{context}: nonempty calls required")
    for index, action in enumerate(steps):
        if (not isinstance(action, dict) or action.get("op") not in {"alloc", "info"}
                or type(action.get("slot")) is not int or action["slot"] != watch):
            raise InputError(f"{context}[{index}]: only watched AES Alloc and Info are bound")
        if action["op"] == "alloc" and (action.get("object_type") != AES_TYPE
                                        or action.get("bits") not in {128, 192, 256}):
            raise InputError(f"{context}[{index}]: AES-128/192/256 allocation required")
    return binding


def _finish(result: dict, capture_error: str | None,
            reason: str = "no_successful_allocation_before_Info") -> dict:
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


def assess_object_info_initial(binding: dict, steps: list[dict], observations: list[dict],
                               mask: int = 0x7F,
                               capture_error: str | None = None) -> dict:
    """Check the initial six-field GP projection after successful AES allocation."""
    validate_object_info_initial_binding(binding, steps, "requirement")
    result = {"template": binding["template"], "api": binding["api"],
              "source_case_id": binding["source_case_id"],
              "instance_id": binding["instance_id"],
              "watched_slot": binding["watched_slot"],
              "binding_status": "partial_binding", "scope": binding["scope"],
              "applicability": "not_established", "exercise": "missed",
              "status": "not_applicable", "issues": [], "witness_indices": None,
              "protocols": [],
              "unbound_clauses": ["handleFlags", "high or reserved usage bits",
                                  "initialized transient objects", "persistent objects",
                                  "other object types and faults"]}
    allocation_index = allocation_bits = None
    for index, action in enumerate(steps):
        if action["op"] == "alloc":
            if index < len(observations):
                response = observations[index]
                if response.get("outcome") == "return" and response.get("api_result") == 0:
                    allocation_index, allocation_bits = index, action["bits"]
                elif response.get("outcome") == "panic":
                    break
            continue
        if allocation_index is None:
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"allocation": allocation_index, "info": index}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "Initial Info response missing"})
            continue
        response = observations[index]
        protocol["exercise"] = "achieved"
        if response.get("outcome") != "return" or response.get("api_result") != 0:
            protocol["status"] = "fail"
            protocol["issues"].append({"step": index, "field": "info_response",
                "expected": {"outcome": "return", "api_result": 0}, "actual": response,
                "message": "A live newly allocated AES object must return information"})
            continue
        output = response.get("outputs")
        if not isinstance(output, dict) or any(field not in output for field in INFO_FIELDS):
            protocol["issues"].append({"step": index, "field": "outputs",
                                       "message": "Initial Info output is incomplete"})
            continue
        expected = {"objectType": AES_TYPE, "maxObjectSize": allocation_bits,
                    "objectSize": 0, "objectUsage": mask,
                    "dataSize": 0, "dataPosition": 0}
        protocol["status"] = "pass"
        for field, value in expected.items():
            actual = output[field] & mask if field == "objectUsage" else output[field]
            if actual != value:
                protocol["status"] = "fail"
                protocol["issues"].append({"step": index, "field": f"outputs.{field}",
                    "expected": value, "actual": output[field],
                    "message": "New transient object information violates the scoped GP field relation"})
    return _finish(result, capture_error)


def assess_allocate_initial(binding: dict, steps: list[dict], observations: list[dict],
                            mask: int = 0x7F,
                            capture_error: str | None = None) -> dict:
    """Assess a successful AES allocation through the immediately following Info.

    A resource-error allocation is outside this success branch. The fixture
    assumes a successful allocation, then checks the new container's public
    type, size limit, uninitialized size, and initial usage bits. The Info
    API's own field contract is assessed separately by assess_object_info_initial.
    """
    validate_allocate_initial_binding(binding, steps, "requirement")
    result = {"template": binding["template"], "api": binding["api"],
              "source_case_id": binding["source_case_id"],
              "instance_id": binding["instance_id"],
              "watched_slot": binding["watched_slot"],
              "binding_status": "partial_binding", "scope": binding["scope"],
              "applicability": "not_established", "exercise": "missed",
              "status": "not_applicable", "issues": [], "witness_indices": None,
              "protocols": [],
              "unbound_clauses": ["allocation errors and resource exhaustion",
                                  "handleFlags", "high or reserved usage bits",
                                  "material and private allocation state",
                                  "other object types and sizes"]}
    for index, action in enumerate(steps):
        if action["op"] != "alloc" or index >= len(observations):
            continue
        allocation = observations[index]
        if allocation.get("outcome") != "return" or allocation.get("api_result") != 0:
            continue
        probe_index = index + 1
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"allocation": index, "info": probe_index}}
        result["protocols"].append(protocol)
        if (probe_index >= len(steps) or steps[probe_index]["op"] != "info"
                or probe_index >= len(observations)):
            protocol["issues"].append({"step": probe_index, "field": "info",
                                       "message": "Immediate Info probe after allocation is missing"})
            continue
        response = observations[probe_index]
        protocol["exercise"] = "achieved"
        if response.get("outcome") != "return" or response.get("api_result") != 0:
            protocol["status"] = "fail"
            protocol["issues"].append({"step": probe_index, "field": "info_response",
                "expected": {"outcome": "return", "api_result": 0}, "actual": response,
                "message": "A newly allocated AES container must be observable"})
            continue
        output = response.get("outputs")
        expected = {"objectType": AES_TYPE, "maxObjectSize": action["bits"],
                    "objectSize": 0, "objectUsage": mask}
        if not isinstance(output, dict) or any(field not in output for field in expected):
            protocol["issues"].append({"step": probe_index, "field": "outputs",
                                       "message": "Allocation probe output is incomplete"})
            continue
        protocol["status"] = "pass"
        for field, value in expected.items():
            actual = output[field] & mask if field == "objectUsage" else output[field]
            if actual != value:
                protocol["status"] = "fail"
                protocol["issues"].append({"step": probe_index,
                    "field": f"outputs.{field}", "expected": value,
                    "actual": output[field],
                    "message": "New AES container violates its initial-state contract"})
    return _finish(result, capture_error, "no_successful_AES_allocation")
