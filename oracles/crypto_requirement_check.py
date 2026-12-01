#!/usr/bin/env python3
"""Independent GP checks for the scoped operation-handle contracts.

This module consumes only the submitted API steps and the actual public
observations. It deliberately has no Maude or model-adapter dependency.
"""
from __future__ import annotations

from typing import Any


FREE_NULL_CARD = "GP131-TEE_FreeOperation-null_noop"
SAME_KEY_CARD = "GP131-TEE_SetOperationKey2-same_object"
COPY_INCOMPATIBLE_CARD = "GP131-TEE_CopyOperation-incompatible_handles"
OP_INFO_CARD = "GP131-TEE_GetOperationInfo-describe"
COPY_SUCCESS_CARD = "GP131-TEE_CopyOperation-copy_state_and_keys"
OP_INFO_MULTIPLE_SHORT_CARD = "GP131-TEE_GetOperationInfoMultiple-short_structure"
OP_INFO_MULTIPLE_FULL_CARD = "GP131-TEE_GetOperationInfoMultiple-describe_all_keys"
TEE_ERROR_SECURITY = 0xFFFF000F
TEE_ERROR_SHORT_BUFFER = 0xFFFF0010
AES_TYPE = 0xA0000010
AES_XTS = 0x10000410
AES_CBC_NOPAD = 0x10000110
HANDLE_INITIALIZED = 0x00020000
HANDLE_KEY_SET = 0x00040000
HANDLE_EXPECT_TWO_KEYS = 0x00080000
HANDLE_EXTRACTING = 0x00100000
DEFINED_HANDLE_FLAGS = (HANDLE_INITIALIZED | HANDLE_KEY_SET |
                        HANDLE_EXPECT_TWO_KEYS | HANDLE_EXTRACTING)
OP_INFO_FIELDS = (
    # GP leaves digestLength undefined for AES cipher operations (§6.2.3).
    "algorithm", "operationClass", "mode", "maxKeySize",
    "handleState", "keySize", "requiredKeyUsage",
)


def _void_returned(observation: Any) -> bool:
    return (isinstance(observation, dict)
            and observation.get("outcome") == "return"
            and observation.get("invoke_result", 0) == 0
            and observation.get("api_result") is None)


def _operation_info(observation: Any) -> dict[str, int | None] | None:
    if not _void_returned(observation):
        return None
    outputs = observation.get("outputs")
    if not isinstance(outputs, dict):
        return None
    undefined_cbc_size = (outputs.get("algorithm") == AES_CBC_NOPAD
                          and type(outputs.get("handleState")) is int
                          and not outputs["handleState"] & HANDLE_KEY_SET)
    if any(type(outputs.get(name)) is not int for name in OP_INFO_FIELDS
           if name != "keySize" or not undefined_cbc_size):
        return None
    return {name: outputs.get(name) for name in OP_INFO_FIELDS}


def _finish(result: dict, capture_error: str | None, missed_reason: str) -> dict:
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
            result["issues"].append({"field": "observation", "message": capture_error,
                                     "detail": "An invalid capture cannot certify this relation"})
    elif capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown",
                       "status": "inconclusive"})
        result["issues"] = [{"field": "observation", "message": capture_error}]
    else:
        result["reason"] = missed_reason
    return result


def assess_free_operation_null(binding: dict, steps: list[dict],
                               observations: list[dict], mask: int = 0x7F,
                               capture_error: str | None = None) -> dict:
    """Check the §6.2.2 NULL no-op via public operation-info snapshots.

    A NULL call returning normally is insufficient to establish the no-op
    property. The supported projection requires an immediately preceding and
    following GetOperationInfo on the same live operation. A NULL-call Panic is
    independently a definite failure even if the second probe is unavailable.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != FREE_NULL_CARD
            or binding.get("api") != "TEE_FreeOperation"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-null-noop: unreviewed FreeOperation binding")
    result = {
        **{key: binding[key] for key in ("template", "api", "source_case_id",
                                         "instance_id") if key in binding},
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [],
        "unbound_clauses": ["other live operations and hidden TA state"],
    }
    for index, step in enumerate(steps):
        if step.get("op") != "op_free" or step.get("slot") != -1:
            continue
        before_index, after_index = index - 1, index + 1
        indices = {"before_info": before_index if before_index >= 0 else None,
                   "null_call": index,
                   "after_info": after_index if after_index < len(steps) else None}
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": indices}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "FreeOperation(NULL) response missing"})
            continue
        response = observations[index]
        if not _void_returned(response):
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"].append({"step": index, "field": "null_response",
                                       "expected": {"outcome": "return", "api_result": None},
                                       "actual": response,
                                       "message": "FreeOperation(NULL) must return without a TA Panic"})
            continue
        if (before_index < 0 or after_index >= len(steps)
                or steps[before_index].get("op") != "op_info"
                or steps[after_index].get("op") != "op_info"
                or type(steps[before_index].get("slot")) is not int
                or steps[before_index]["slot"] < 0
                or steps[before_index]["slot"] != steps[after_index].get("slot")):
            protocol["issues"].append({"field": "probe",
                                       "message": "Same-live-operation Info probes must bracket the NULL call"})
            continue
        if before_index >= len(observations):
            protocol["issues"].append({"step": before_index, "field": "observation",
                                       "message": "Pre-Info response missing"})
            continue
        before = _operation_info(observations[before_index])
        if before is None:
            protocol["issues"].append({"step": before_index, "field": "outputs",
                                       "message": "Valid pre-Info fields are needed to establish a live operation"})
            continue
        if after_index >= len(observations):
            protocol["issues"].append({"step": after_index, "field": "observation",
                                       "message": "Post-Info response missing"})
            continue
        after_response = observations[after_index]
        after = _operation_info(after_response)
        protocol["exercise"] = "achieved"
        if after is None:
            if not _void_returned(after_response):
                protocol["status"] = "fail"
                protocol["issues"].append({"step": after_index, "field": "post_info_response",
                                           "expected": {"outcome": "return", "api_result": None},
                                           "actual": after_response,
                                           "message": "The watched operation must remain usable"})
            else:
                protocol["issues"].append({"step": after_index, "field": "outputs",
                                           "message": "Post-Info fields are incomplete"})
            continue
        changed = [(name, before[name], after[name]) for name in OP_INFO_FIELDS
                   if before[name] != after[name]]
        protocol["status"] = "fail" if changed else "pass"
        protocol["issues"] += [
            {"step": after_index, "field": f"outputs.{name}",
             "expected": old, "actual": new,
             "message": "FreeOperation(NULL) must preserve the watched operation"}
            for name, old, new in changed
        ]
    return _finish(result, capture_error, "no_selected_FreeOperation_NULL_call")


def _assessment(binding: dict, unbound: list[str]) -> dict:
    return {
        **{key: binding[key] for key in ("template", "api", "source_case_id",
                                         "instance_id") if key in binding},
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [], "unbound_clauses": unbound,
    }


def _successful_result(observation: Any) -> bool:
    return (isinstance(observation, dict) and observation.get("outcome") == "return"
            and observation.get("invoke_result", 0) == 0
            and observation.get("api_result") == 0)


def _last_successful_allocation(steps: list[dict], observations: list[dict],
                                limit: int, op: str, slot: int) -> tuple[int, dict] | None:
    """Find a current successfully allocated slot using only public events."""
    latest = None
    for index in range(min(limit, len(observations))):
        step = steps[index]
        if step.get("slot") != slot:
            continue
        if step.get("op") == op and _successful_result(observations[index]):
            latest = (index, step)
        elif step.get("op") == ("op_free" if op == "op_alloc" else "free"):
            if _void_returned(observations[index]):
                latest = None
    return latest


def assess_set_operation_key2_same_object(binding: dict, steps: list[dict],
                                          observations: list[dict], mask: int = 0x7F,
                                          capture_error: str | None = None) -> dict:
    """Check §6.2.7's SECURITY return for one initialized AES key used twice.

    The scope uses the AES-XTS/128-bit-key fixture supported by this driver.
    An incompatible or uninitialized key could trigger a different GP clause,
    so the relevant allocation and Populate successes are established first.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != SAME_KEY_CARD
            or binding.get("api") != "TEE_SetOperationKey2"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-same-key: unreviewed SetOperationKey2 binding")
    result = _assessment(binding, ["SM2_KEP and non-AES key types",
                                   "other key sizes, modes, and operation states"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_set_key2":
            continue
        key_slot = step.get("key1_slot")
        operation_slot = step.get("slot")
        if (type(key_slot) is not int or key_slot < 0
                or key_slot != step.get("key2_slot")
                or type(operation_slot) is not int or operation_slot < 0):
            continue
        operation = _last_successful_allocation(steps, observations, index,
                                                "op_alloc", operation_slot)
        key = _last_successful_allocation(steps, observations, index,
                                          "alloc", key_slot)
        if operation is None or key is None:
            continue
        operation_index, operation_step = operation
        key_index, key_step = key
        if (operation_step.get("algorithm") != AES_XTS
                or operation_step.get("bits") != 256
                or operation_step.get("mode") not in (0, 1)
                or key_step.get("object_type") != AES_TYPE
                or key_step.get("bits") != 128):
            continue
        if any(s.get("slot") == operation_slot and s.get("op") in
               {"op_set_key", "op_set_key2", "op_copy"}
               for s in steps[operation_index + 1:index]):
            continue
        populated = [position for position in range(key_index + 1, index)
                     if steps[position].get("op") == "populate"
                     and steps[position].get("slot") == key_slot
                     and len(steps[position].get("key_hex", "")) == 32
                     and position < len(observations)
                     and _successful_result(observations[position])]
        if not populated or any(s.get("slot") == key_slot and s.get("op") in
                                {"restrict", "reset", "free", "copy_attrs"}
                                for s in steps[key_index + 1:index]
                                if s.get("op") != "populate"):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"operation_alloc": operation_index,
                                        "key_alloc": key_index,
                                        "key_populate": populated[-1],
                                        "same_key_call": index}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "SetOperationKey2 response missing"})
            continue
        response = observations[index]
        good = (isinstance(response, dict)
                and response.get("outcome") == "return"
                and response.get("invoke_result", 0) == 0
                and response.get("api_result") == TEE_ERROR_SECURITY)
        protocol.update({"exercise": "achieved", "status": "pass" if good else "fail"})
        if not good:
            protocol["issues"].append({"step": index, "field": "api_result",
                                       "expected": TEE_ERROR_SECURITY,
                                       "actual": response,
                                       "message": "The same initialized object passed twice requires TEE_ERROR_SECURITY"})
    return _finish(result, capture_error, "no_valid_same_initialized_AES_key_pair")


def assess_copy_operation_incompatible(binding: dict, steps: list[dict],
                                       observations: list[dict], mask: int = 0x7F,
                                       capture_error: str | None = None) -> dict:
    """Check §6.2.8's Panic for two live operations of different modes.

    The algorithm and size are held equal. The only selected incompatibility
    is the GP-described mode difference; key-size failures are not assessed.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != COPY_INCOMPATIBLE_CARD
            or binding.get("api") != "TEE_CopyOperation"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-copy-incompatible: unreviewed CopyOperation binding")
    result = _assessment(binding, ["algorithm mismatch", "oversized source key",
                                   "invalid or stale handles", "hardware failure"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_copy":
            continue
        destination, source = step.get("slot"), step.get("src_slot")
        if (type(destination) is not int or type(source) is not int
                or destination < 0 or source < 0 or destination == source):
            continue
        dst = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", destination)
        src = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", source)
        if dst is None or src is None:
            continue
        dst_index, dst_step = dst
        src_index, src_step = src
        if (dst_step.get("algorithm") != src_step.get("algorithm")
                or dst_step.get("bits") != src_step.get("bits")
                or dst_step.get("mode") == src_step.get("mode")
                or dst_step.get("algorithm") not in (0x10000110, AES_XTS)):
            continue
        if any(s.get("op") in {"op_set_key", "op_set_key2", "op_copy"}
               and s.get("slot") in (destination, source)
               for s in steps[min(dst_index, src_index) + 1:index]):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"destination_alloc": dst_index,
                                        "source_alloc": src_index,
                                        "incompatible_copy": index}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "CopyOperation response missing"})
            continue
        response = observations[index]
        good = isinstance(response, dict) and response.get("outcome") == "panic"
        protocol.update({"exercise": "achieved", "status": "pass" if good else "fail"})
        if not good:
            protocol["issues"].append({"step": index, "field": "incompatible_copy",
                                       "expected": "panic", "actual": response,
                                       "message": "Different operation modes require TA Panic"})
    return _finish(result, capture_error, "no_selected_incompatible_live_operations")


def assess_copy_operation_oversize(binding: dict, steps: list[dict],
                                   observations: list[dict], mask: int = 0x7F,
                                   capture_error: str | None = None) -> dict:
    """Check §6.2.8's Panic when an installed source key exceeds dst maximum.

    This is a separate projection of the same GP card as mode incompatibility.
    Actual successful Allocate/Populate/SetOperationKey calls establish the
    material size; a merely requested size without successful calls does not.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != COPY_INCOMPATIBLE_CARD
            or binding.get("api") != "TEE_CopyOperation"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-copy-oversize: unreviewed CopyOperation binding")
    result = _assessment(binding, ["algorithm or mode mismatch", "invalid handles",
                                   "other key types and operation states"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_copy":
            continue
        destination, source = step.get("slot"), step.get("src_slot")
        if (type(destination) is not int or type(source) is not int
                or destination < 0 or source < 0 or destination == source):
            continue
        dst = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", destination)
        src = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", source)
        if dst is None or src is None:
            continue
        dst_index, dst_step = dst
        src_index, src_step = src
        if (dst_step.get("algorithm") != src_step.get("algorithm")
                or dst_step.get("mode") != src_step.get("mode")
                or dst_step.get("algorithm") != 0x10000110
                or type(dst_step.get("bits")) is not int
                or type(src_step.get("bits")) is not int):
            continue
        key_sets = [position for position in range(src_index + 1, index)
                    if steps[position].get("op") == "op_set_key"
                    and steps[position].get("slot") == source
                    and position < len(observations)
                    and _successful_result(observations[position])]
        if not key_sets:
            continue
        key_set_index = key_sets[-1]
        key_slot = steps[key_set_index].get("key_slot")
        if type(key_slot) is not int or key_slot < 0:
            continue
        key = _last_successful_allocation(steps, observations, key_set_index,
                                          "alloc", key_slot)
        if key is None:
            continue
        key_index, key_step = key
        if key_step.get("object_type") != AES_TYPE:
            continue
        populated = [position for position in range(key_index + 1, key_set_index)
                     if steps[position].get("op") == "populate"
                     and steps[position].get("slot") == key_slot
                     and isinstance(steps[position].get("key_hex"), str)
                     and position < len(observations)
                     and _successful_result(observations[position])]
        if not populated:
            continue
        populate_index = populated[-1]
        key_bits = 4 * len(steps[populate_index]["key_hex"])
        if (key_bits != key_step.get("bits")
                or key_bits not in (128, 192, 256)
                or not dst_step["bits"] < key_bits <= src_step["bits"]):
            continue
        if any(s.get("op") in {"op_set_key", "op_set_key2", "op_copy"}
               and s.get("slot") == source
               for s in steps[key_set_index + 1:index]):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"destination_alloc": dst_index,
                                        "source_alloc": src_index,
                                        "key_alloc": key_index,
                                        "key_populate": populate_index,
                                        "source_set_key": key_set_index,
                                        "oversize_copy": index}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "CopyOperation response missing"})
            continue
        response = observations[index]
        good = isinstance(response, dict) and response.get("outcome") == "panic"
        protocol.update({"exercise": "achieved", "status": "pass" if good else "fail"})
        if not good:
            protocol["issues"].append({"step": index, "field": "oversize_copy",
                                       "expected": "panic", "actual": response,
                                       "message": "Source key larger than destination maximum requires TA Panic"})
    return _finish(result, capture_error, "no_selected_oversize_source_key_copy")


def assess_operation_info_initial(binding: dict, steps: list[dict],
                                  observations: list[dict], mask: int = 0x7F,
                                  capture_error: str | None = None) -> dict:
    """Check §6.2.3 metadata of a freshly allocated AES cipher operation.

    The GP text leaves digestLength undefined for ciphers and unset single-key
    keySize undefined for AES-CBC. These values are ignored. No internal
    OP-TEE state is read.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != OP_INFO_CARD
            or binding.get("api") != "TEE_GetOperationInfo"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-info-initial: unreviewed GetOperationInfo binding")
    result = _assessment(binding, ["digestLength is undefined for cipher operations",
                                   "unset AES-CBC GetOperationInfo.keySize is unspecified",
                                   "keyed and initialized operation states",
                                   "non-AES algorithms"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_info":
            continue
        slot = step.get("slot")
        if type(slot) is not int or slot < 0 or (
                "watched_slot" in binding and slot != binding["watched_slot"]):
            continue
        allocation = _last_successful_allocation(steps, observations, index,
                                                  "op_alloc", slot)
        if allocation is None:
            continue
        allocation_index, allocated = allocation
        algorithm = allocated.get("algorithm")
        mode = allocated.get("mode")
        maximum = allocated.get("bits")
        if (algorithm not in (AES_CBC_NOPAD, AES_XTS)
                or mode not in (0, 1)
                or maximum not in (128, 192, 256)
                or (algorithm == AES_XTS and maximum != 256)):
            continue
        if any(s.get("slot") == slot and s.get("op") in
               {"op_set_key", "op_set_key2", "op_copy"}
               for s in steps[allocation_index + 1:index]):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"operation_alloc": allocation_index,
                                        "operation_info": index}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "GetOperationInfo response missing"})
            continue
        response = observations[index]
        if not _void_returned(response):
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"].append({"step": index, "field": "operation_info_response",
                                       "expected": {"outcome": "return", "api_result": None},
                                       "actual": response,
                                       "message": "A live operation must return information"})
            continue
        info = _operation_info(response)
        if info is None:
            protocol["issues"].append({"step": index, "field": "outputs",
                                       "message": "GetOperationInfo fields are incomplete"})
            continue
        expected = {
            "algorithm": algorithm,
            "mode": mode,
            "maxKeySize": maximum,
            "operationClass": 1,
            "requiredKeyUsage": (0 if algorithm == AES_XTS else
                                 2 if mode == 0 else 4),
        }
        if algorithm == AES_XTS:
            expected["keySize"] = 0
        expected_flags = HANDLE_EXPECT_TWO_KEYS if algorithm == AES_XTS else 0
        issues = [
            {"step": index, "field": f"outputs.{name}",
             "expected": value, "actual": info[name],
             "message": "GetOperationInfo must describe the allocated operation"}
            for name, value in expected.items() if info[name] != value
        ]
        if (info["handleState"] & DEFINED_HANDLE_FLAGS) != expected_flags:
            issues.append({"step": index, "field": "outputs.handleState",
                           "expected_defined_flags": expected_flags,
                           "actual_defined_flags": info["handleState"] & DEFINED_HANDLE_FLAGS,
                           "message": "Fresh operation flags must match its key configuration"})
        protocol["issues"] = issues
        protocol.update({"exercise": "achieved", "status": "fail" if issues else "pass"})
    return _finish(result, capture_error, "no_fresh_AES_operation_Info_probe")


def assess_copy_operation_success(binding: dict, steps: list[dict],
                                  observations: list[dict], mask: int = 0x7F,
                                  capture_error: str | None = None) -> dict:
    """Check the public metadata projection of a compatible §6.2.8 copy.

    GetOperationInfo cannot expose key bytes, so matching keySize and key-set
    flags does not establish material equality. That GP clause remains partial.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != COPY_SUCCESS_CARD
            or binding.get("api") != "TEE_CopyOperation"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-copy-success: unreviewed CopyOperation binding")
    result = _assessment(binding, ["exact key-material byte equality",
                                   "active/extracting operation states",
                                   "non-AES algorithms and persistent keys"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_copy":
            continue
        destination, source = step.get("slot"), step.get("src_slot")
        if (type(destination) is not int or type(source) is not int
                or destination < 0 or source < 0 or destination == source
                or ("watched_slot" in binding and destination != binding["watched_slot"])
                or ("actor_slot" in binding and source != binding["actor_slot"])):
            continue
        dst = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", destination)
        src = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", source)
        if dst is None or src is None or index == 0:
            continue
        dst_index, dst_step = dst
        src_index, src_step = src
        if (dst_step.get("algorithm") != src_step.get("algorithm")
                or dst_step.get("algorithm") != AES_CBC_NOPAD
                or dst_step.get("mode") != src_step.get("mode")
                or dst_step.get("mode") not in (0, 1)
                or type(dst_step.get("bits")) is not int):
            continue
        if (steps[index - 1].get("op") != "op_info"
                or steps[index - 1].get("slot") != source
                or index - 1 >= len(observations)):
            continue
        source_info = _operation_info(observations[index - 1])
        if (source_info is None or source_info["algorithm"] != AES_CBC_NOPAD
                or source_info["operationClass"] != 1
                or source_info["mode"] != dst_step["mode"]
                or type(source_info["keySize"]) is not int
                or source_info["keySize"] <= 0
                or source_info["keySize"] > dst_step["bits"]
                or not (source_info["handleState"] & HANDLE_KEY_SET)
                or source_info["handleState"] &
                   (HANDLE_INITIALIZED | HANDLE_EXTRACTING)):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"destination_alloc": dst_index,
                                        "source_alloc": src_index,
                                        "source_info": index - 1,
                                        "copy": index,
                                        "destination_info": index + 1 if index + 1 < len(steps) else None}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "CopyOperation response missing"})
            continue
        copy_response = observations[index]
        if not _void_returned(copy_response):
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"].append({"step": index, "field": "copy_response",
                                       "expected": {"outcome": "return", "api_result": None},
                                       "actual": copy_response,
                                       "message": "Compatible CopyOperation must return normally"})
            continue
        if (index + 1 >= len(steps)
                or steps[index + 1].get("op") != "op_info"
                or steps[index + 1].get("slot") != destination):
            protocol["issues"].append({"field": "probe",
                                       "message": "Destination Info probe must follow the Copy call"})
            continue
        if index + 1 >= len(observations):
            protocol["issues"].append({"step": index + 1, "field": "observation",
                                       "message": "Destination Info response missing"})
            continue
        after_response = observations[index + 1]
        after = _operation_info(after_response)
        protocol["exercise"] = "achieved"
        if after is None:
            if not _void_returned(after_response):
                protocol["status"] = "fail"
                protocol["issues"].append({"step": index + 1, "field": "post_info_response",
                                           "expected": {"outcome": "return", "api_result": None},
                                           "actual": after_response,
                                           "message": "Copied destination must remain observable"})
            else:
                protocol["issues"].append({"step": index + 1, "field": "outputs",
                                           "message": "Destination Info fields are incomplete"})
            continue
        expected = {name: source_info[name] for name in
                    ("algorithm", "operationClass", "mode", "keySize",
                     "requiredKeyUsage")}
        expected["maxKeySize"] = dst_step["bits"]
        issues = [
            {"step": index + 1, "field": f"outputs.{name}",
             "expected": value, "actual": after[name],
             "message": "Destination public metadata must reflect the copied state"}
            for name, value in expected.items() if after[name] != value
        ]
        before_flags = source_info["handleState"] & DEFINED_HANDLE_FLAGS
        after_flags = after["handleState"] & DEFINED_HANDLE_FLAGS
        if after_flags != before_flags:
            issues.append({"step": index + 1, "field": "outputs.handleState",
                           "expected_defined_flags": before_flags,
                           "actual_defined_flags": after_flags,
                           "message": "Destination public handle flags must match source state"})
        protocol["issues"] = issues
        protocol["status"] = "fail" if issues else "pass"
    return _finish(result, capture_error, "no_compatible_keyed_CopyOperation_with_Info_probes")


def assess_copy_operation_unkeyed(binding: dict, steps: list[dict],
                                  observations: list[dict], mask: int = 0x7F,
                                  capture_error: str | None = None) -> dict:
    """Check the public state projection of a compatible unkeyed §6.2.8 copy.

    This short partition requires freshly allocated, unkeyed AES-CBC handles.
    It does not test copying key bytes or clearing a preexisting destination
    key. Those GP clauses remain explicitly unbound for this partition.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != COPY_SUCCESS_CARD
            or binding.get("api") != "TEE_CopyOperation"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-copy-unkeyed: unreviewed CopyOperation binding")
    result = _assessment(binding, ["key-material copying: source has no key",
                                   "clearing a preexisting destination key",
                                   "unset AES-CBC GetOperationInfo.keySize is unspecified",
                                   "active/extracting operation states",
                                   "non-AES algorithms"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_copy":
            continue
        destination, source = step.get("slot"), step.get("src_slot")
        if (type(destination) is not int or type(source) is not int
                or destination < 0 or source < 0 or destination == source
                or ("watched_slot" in binding and destination != binding["watched_slot"])
                or ("actor_slot" in binding and source != binding["actor_slot"])):
            continue
        dst = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", destination)
        src = _last_successful_allocation(steps, observations, index,
                                          "op_alloc", source)
        if dst is None or src is None or index == 0:
            continue
        dst_index, dst_step = dst
        src_index, src_step = src
        if (dst_step.get("algorithm") != AES_CBC_NOPAD
                or src_step.get("algorithm") != AES_CBC_NOPAD
                or dst_step.get("mode") != src_step.get("mode")
                or dst_step.get("mode") not in (0, 1)
                or dst_step.get("bits") not in (128, 192, 256)
                or src_step.get("bits") not in (128, 192, 256)):
            continue
        if any(s.get("op") in {"op_set_key", "op_set_key2", "op_copy"}
               and s.get("slot") in (destination, source)
               for s in steps[min(dst_index, src_index) + 1:index]):
            continue
        if (steps[index - 1].get("op") != "op_info"
                or steps[index - 1].get("slot") != source
                or index - 1 >= len(observations)):
            continue
        before = _operation_info(observations[index - 1])
        if (before is None or before["algorithm"] != AES_CBC_NOPAD
                or before["operationClass"] != 1
                or before["mode"] != dst_step["mode"]
                or before["maxKeySize"] != src_step["bits"]
                or before["handleState"] & DEFINED_HANDLE_FLAGS):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"destination_alloc": dst_index,
                                        "source_alloc": src_index,
                                        "source_info": index - 1,
                                        "copy": index,
                                        "destination_info": index + 1 if index + 1 < len(steps) else None}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "CopyOperation response missing"})
            continue
        response = observations[index]
        if not _void_returned(response):
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"].append({"step": index, "field": "copy_response",
                                       "expected": {"outcome": "return", "api_result": None},
                                       "actual": response,
                                       "message": "Compatible CopyOperation must return normally"})
            continue
        if (index + 1 >= len(steps)
                or steps[index + 1].get("op") != "op_info"
                or steps[index + 1].get("slot") != destination):
            protocol["issues"].append({"field": "probe",
                                       "message": "Destination Info probe must follow the Copy call"})
            continue
        if index + 1 >= len(observations):
            protocol["issues"].append({"step": index + 1, "field": "observation",
                                       "message": "Destination Info response missing"})
            continue
        after_response = observations[index + 1]
        after = _operation_info(after_response)
        protocol["exercise"] = "achieved"
        if after is None:
            if not _void_returned(after_response):
                protocol["status"] = "fail"
                protocol["issues"].append({"step": index + 1, "field": "post_info_response",
                                           "expected": {"outcome": "return", "api_result": None},
                                           "actual": after_response,
                                           "message": "Copied destination must remain observable"})
            else:
                protocol["issues"].append({"step": index + 1, "field": "outputs",
                                           "message": "Destination Info fields are incomplete"})
            continue
        expected = {name: before[name] for name in
                    ("algorithm", "operationClass", "mode", "keySize",
                     "requiredKeyUsage")}
        expected["maxKeySize"] = dst_step["bits"]
        issues = [
            {"step": index + 1, "field": f"outputs.{name}",
             "expected": value, "actual": after[name],
             "message": "Destination metadata must reflect the unkeyed source state"}
            for name, value in expected.items() if after[name] != value
        ]
        before_flags = before["handleState"] & DEFINED_HANDLE_FLAGS
        after_flags = after["handleState"] & DEFINED_HANDLE_FLAGS
        if after_flags != before_flags:
            issues.append({"step": index + 1, "field": "outputs.handleState",
                           "expected_defined_flags": before_flags,
                           "actual_defined_flags": after_flags,
                           "message": "Destination public handle flags must match source state"})
        protocol["issues"] = issues
        protocol["status"] = "fail" if issues else "pass"
    return _finish(result, capture_error, "no_compatible_unkeyed_CopyOperation_with_Info_probes")


def assess_operation_info_multiple_short(binding: dict, steps: list[dict],
                                         observations: list[dict], mask: int = 0x7F,
                                         capture_error: str | None = None) -> dict:
    """Check §6.2.4 SHORT_BUFFER and §3.4.4's required byte count.

    The size follows the public §6.1.3 C layout: eight uint32_t header fields
    plus one two-uint32_t key entry for AES-CBC, or two for AES-XTS. This is
    derived from the GP specification, independent of Maude expected values.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != OP_INFO_MULTIPLE_SHORT_CARD
            or binding.get("api") != "TEE_GetOperationInfoMultiple"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-info-multiple-short: unreviewed binding")
    result = _assessment(binding, ["output buffer bytes on SHORT_BUFFER are undefined",
                                   "operation state after query is not observed",
                                   "non-AES algorithms and other capacity partitions"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_info_multiple":
            continue
        slot = step.get("slot")
        capacity = step.get("operation_size")
        if (type(slot) is not int or slot < 0
                or ("watched_slot" in binding and slot != binding["watched_slot"])
                or type(capacity) is not int or capacity not in (0, 32)):
            continue
        allocation = _last_successful_allocation(steps, observations, index,
                                                  "op_alloc", slot)
        if allocation is None:
            continue
        allocation_index, allocated = allocation
        algorithm = allocated.get("algorithm")
        if (algorithm == AES_CBC_NOPAD
                and allocated.get("mode") in (0, 1)
                and allocated.get("bits") in (128, 192, 256)):
            number_of_keys = 1
        elif (algorithm == AES_XTS
              and allocated.get("mode") in (0, 1)
              and allocated.get("bits") == 256):
            number_of_keys = 2
        else:
            continue
        required_size = 8 * 4 + number_of_keys * (2 * 4)
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"operation_alloc": allocation_index,
                                        "operation_info_multiple": index}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "GetOperationInfoMultiple response missing"})
            continue
        response = observations[index]
        if (not isinstance(response, dict)
                or response.get("outcome") != "return"
                or response.get("invoke_result", 0) != 0
                or response.get("api_result") != TEE_ERROR_SHORT_BUFFER):
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"].append({"step": index, "field": "short_buffer_response",
                                       "expected": {"outcome": "return",
                                                    "api_result": TEE_ERROR_SHORT_BUFFER},
                                       "actual": response,
                                       "message": "Capacity below this operation's required size needs SHORT_BUFFER"})
            continue
        outputs = response.get("outputs")
        actual_size = outputs.get("operationSize") if isinstance(outputs, dict) else None
        if type(actual_size) is not int:
            protocol["issues"].append({"step": index, "field": "outputs.operationSize",
                                       "message": "Required byte count was not captured"})
            continue
        protocol["exercise"] = "achieved"
        if actual_size != required_size:
            protocol["status"] = "fail"
            protocol["issues"].append({"step": index,
                                       "field": "outputs.operationSize",
                                       "expected": required_size,
                                       "actual": actual_size,
                                       "message": "SHORT_BUFFER must report the required GP structure size"})
        else:
            protocol["status"] = "pass"
    return _finish(result, capture_error, "no_live_AES_operation_with_0_or_32_byte_info_multiple_capacity")


def assess_operation_info_multiple_full(binding: dict, steps: list[dict],
                                        observations: list[dict], mask: int = 0x7F,
                                        capture_error: str | None = None) -> dict:
    """Check defined §6.2.4 public fields for a fresh AES operation.

    The independently computed capacity is the exact §6.1.3 C layout size.
    The scope uses a successful AllocateOperation with no intervening key or
    state transition, so all keyInformation keySize entries must be zero.
    """
    del mask
    if (not isinstance(binding, dict)
            or binding.get("source_case_id") != OP_INFO_MULTIPLE_FULL_CARD
            or binding.get("api") != "TEE_GetOperationInfoMultiple"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("operation-info-multiple-full: unreviewed binding")
    result = _assessment(binding, ["active, extracting, and programmed-key operation states",
                                   "non-AES algorithms and zero-key operations",
                                   "unchanged trailing capacity beyond required keyInformation"])
    for index, step in enumerate(steps):
        if step.get("op") != "op_info_multiple":
            continue
        slot = step.get("slot")
        if (type(slot) is not int or slot < 0
                or ("watched_slot" in binding and slot != binding["watched_slot"])):
            continue
        allocation = _last_successful_allocation(steps, observations, index,
                                                  "op_alloc", slot)
        if allocation is None:
            continue
        allocation_index, allocated = allocation
        algorithm = allocated.get("algorithm")
        mode = allocated.get("mode")
        maximum = allocated.get("bits")
        if (algorithm == AES_CBC_NOPAD and mode in (0, 1)
                and maximum in (128, 192, 256)):
            number_of_keys = 1
        elif algorithm == AES_XTS and mode in (0, 1) and maximum == 256:
            number_of_keys = 2
        else:
            continue
        required_size = 8 * 4 + number_of_keys * (2 * 4)
        if step.get("operation_size") != required_size:
            continue
        if any(s.get("slot") == slot and s.get("op") in
               {"op_set_key", "op_set_key2", "op_copy"}
               for s in steps[allocation_index + 1:index]):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"operation_alloc": allocation_index,
                                        "operation_info_multiple": index}}
        result["protocols"].append(protocol)
        if index >= len(observations):
            protocol["issues"].append({"step": index, "field": "observation",
                                       "message": "GetOperationInfoMultiple response missing"})
            continue
        response = observations[index]
        if not _successful_result(response):
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"].append({"step": index, "field": "full_info_response",
                                       "expected": {"outcome": "return", "api_result": 0},
                                       "actual": response,
                                       "message": "Sufficient capacity for this live operation requires success"})
            continue
        outputs = response.get("outputs")
        expected_usage = 2 if mode == 0 else 4
        expected_flags = HANDLE_EXPECT_TWO_KEYS if number_of_keys == 2 else 0
        expected = {
            "operationSize": required_size,
            "algorithm": algorithm,
            "operationClass": 1,
            "mode": mode,
            "digestLength": 0,  # Explicitly defined as zero for ciphers in §6.2.4.
            "maxKeySize": maximum,
            "operationState": 0,
            "numberOfKeys": number_of_keys,
        }
        if (not isinstance(outputs, dict)
                or any(type(outputs.get(name)) is not int for name in expected)
                or type(outputs.get("handleState")) is not int
                or not isinstance(outputs.get("keyInformation"), list)):
            protocol["issues"].append({"step": index, "field": "outputs",
                                       "message": "Required public operation fields were not captured"})
            continue
        protocol["exercise"] = "achieved"
        issues = [
            {"step": index, "field": f"outputs.{name}",
             "expected": value, "actual": outputs[name],
             "message": "GetOperationInfoMultiple field differs from the GP contract"}
            for name, value in expected.items() if outputs[name] != value
        ]
        actual_flags = outputs["handleState"] & DEFINED_HANDLE_FLAGS
        if actual_flags != expected_flags:
            issues.append({"step": index, "field": "outputs.handleState",
                           "expected_defined_flags": expected_flags,
                           "actual_defined_flags": actual_flags,
                           "message": "Fresh operation handle flags differ from the GP contract"})
        keys = outputs["keyInformation"]
        if len(keys) != number_of_keys:
            issues.append({"step": index, "field": "outputs.keyInformation",
                           "expected_length": number_of_keys, "actual_length": len(keys),
                           "message": "Each required key needs one information entry"})
        for key_index, key in enumerate(keys[:number_of_keys]):
            if not isinstance(key, dict):
                issues.append({"step": index,
                               "field": f"outputs.keyInformation[{key_index}]",
                               "message": "Key information entry must be captured"})
                continue
            for field, value in (("keySize", 0),
                                 ("requiredKeyUsage", expected_usage)):
                if key.get(field) != value:
                    issues.append({"step": index,
                                   "field": f"outputs.keyInformation[{key_index}].{field}",
                                   "expected": value, "actual": key.get(field),
                                   "message": "Unkeyed operation must report its key requirement"})
        protocol["issues"] = issues
        protocol["status"] = "fail" if issues else "pass"
    return _finish(result, capture_error, "no_fresh_AES_operation_with_exact_full_info_multiple_capacity")
