#!/usr/bin/env python3
"""Check reviewed GP requirements from actual public API observations.

This module contains no GP model, Maude, or allowed-trace membership code.
The scoped assessment functions are copied without semantic changes from the
pre-refactor compare.py; card validation and dispatch are added below them.
"""
from __future__ import annotations

from typing import Any
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oracles"))
import hashlib
import json

import copy_attrs_requirement
import crypto_requirement_check
import object_additional_requirement
import digest_requirement
import reset_requirement
import object_info_requirement
import populate_copy_requirement
import copy_material_requirement
import source_panic_requirement
import clear_key_requirement
import digest_accumulate_requirement
import digest_extract_requirement

CRYPTO_OPS = {"op_alloc", "op_set_key", "op_set_key2", "op_info",
              "op_info_multiple", "op_copy", "op_free"}
CRYPTO_GOALS = {"operation-key": "op_set_key", "operation-key2": "op_set_key2",
                "operation-copy": "op_copy"}
OPS = {"alloc", "info", "restrict", "reset", "free", "populate", "copy_attrs"} | CRYPTO_OPS
VOID_OPS = {"reset", "free", "op_info", "op_copy", "op_free"}
OPERATION_FLAG_MASK = 0x1E0000
OPERATION_COMMON_FIELDS = ("algorithm", "operationClass", "mode", "digestLength", "maxKeySize")
OPERATION_INFO_FIELDS = OPERATION_COMMON_FIELDS + ("keySize", "requiredKeyUsage", "handleState")
INFO_OUTPUT_LIMITS = {
    "objectType": 0xFFFFFFFF, "maxObjectSize": 0xFFFFFFFF,
    "objectSize": 0xFFFFFFFF, "objectUsage": 0xFFFFFFFF,
    "dataSize": 0xFFFFFFFFFFFFFFFF, "dataPosition": 0xFFFFFFFFFFFFFFFF,
}
USAGE_BITS = {1, 2, 4, 8, 16, 32, 64}
USAGE_TRANSITION_API = "TEE_RestrictObjectUsage1"
USAGE_TRANSITION_INSTANCE = "GP131-INSTANCE::TEE_RestrictObjectUsage1::state_transition"
USAGE_RESET_API = "TEE_ResetTransientObject"
USAGE_RESET_INSTANCE = "GP131-INSTANCE::TEE_ResetTransientObject::state_transition"
USAGE_RESET_CASE = "GP131-TEE_ResetTransientObject-reset_material_and_rights"
NULL_RESPONSE_APIS = {
    "TEE_GetObjectInfo1": "info", "TEE_RestrictObjectUsage1": "restrict",
}
NULL_NOOP_APIS = {
    "TEE_FreeTransientObject": ("free", "resource_lifecycle"),
    "TEE_ResetTransientObject": ("reset", "state_transition"),
}
ISOLATION_APIS = {
    "TEE_RestrictObjectUsage1": "restrict",
    "TEE_ResetTransientObject": "reset", "TEE_FreeTransientObject": "free",
}


class InputError(ValueError):
    pass


def validate_requirement_binding(binding: Any, steps: list[dict], context: str) -> dict:
    """Accept only the explicitly reviewed, partially bound GP 5.5.2 backend."""
    if not isinstance(binding, dict):
        raise InputError(f"{context}: usage-transition requires requirement_binding")
    if (binding.get("template") != "state_transition"
            or binding.get("api") != USAGE_TRANSITION_API
            or binding.get("instance_id") != USAGE_TRANSITION_INSTANCE
            or binding.get("status") != "partial_binding"):
        raise InputError(f"{context}: unsupported requirement binding or scope status")
    bit = binding.get("usage_bit")
    old, requested = binding.get("old_bit"), binding.get("requested_bit")
    if type(bit) is not int or bit not in USAGE_BITS:
        raise InputError(f"{context}: usage_bit must be one GP-defined bit in 0x7f")
    if type(old) is not int or old not in (0, 1) or type(requested) is not int or requested not in (0, 1):
        raise InputError(f"{context}: old_bit and requested_bit must be 0 or 1")
    case_id = f"GP131-TEE_RestrictObjectUsage1-usage_bit_old{old}_mask{requested}"
    if binding.get("source_case_id") != case_id:
        raise InputError(f"{context}: source_case_id disagrees with bit partition")
    if not isinstance(binding.get("scope"), dict) or not binding["scope"]:
        raise InputError(f"{context}: partial binding must declare its scope")
    for name in ("catalog_sha256", "case_semantic_sha256"):
        value = binding.get(name)
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise InputError(f"{context}: missing or malformed {name}")
    slots = set()
    for index, step in enumerate(steps):
        if step.get("op") not in {"alloc", "info", "restrict"}:
            raise InputError(f"{context}[{index}]: API outside the partial usage-transition backend")
        if type(step.get("slot")) is not int or step["slot"] < 0:
            raise InputError(f"{context}[{index}]: usage-transition requires a nonnegative handle slot")
        slots.add(step["slot"])
        if step["op"] == "alloc" and (step.get("object_type") != 0xA0000010 or step.get("bits") != 128):
            raise InputError(f"{context}[{index}]: usage-transition supports only AES-128 allocation")
        if step["op"] == "restrict":
            usage = step.get("usage")
            if ("usage_ref" in step or type(usage) is not int or not 0 <= usage <= 0x7F):
                raise InputError(f"{context}[{index}]: literal GP-defined usage mask required")
    if len(slots) != 1:
        raise InputError(f"{context}: usage-transition supports one object slot")
    return binding


def assess_usage_transition(binding: dict, steps: list[dict], observations: list[dict],
                            mask: int = 0x7F, capture_error: str | None = None) -> dict:
    """Assess GP 5.5.2 directly from paired public API snapshots.

    Every applicable protocol is assessed, including protocols after an earlier
    completed target in a longer witness. Exercise completion does not require
    a correct result. A Restrict error/Panic completes its protocol without an
    impossible later probe; a later applicable failure always outranks a pass.
    Only normal, uninitialized AES-128 transient objects are bound here; the
    source obligation's initialized/persistent/attribute clauses stay unbound.
    """
    validate_requirement_binding(binding, steps, "requirement")
    result = {
        "template": binding["template"], "api": binding["api"],
        "source_case_id": binding["source_case_id"], "instance_id": binding["instance_id"],
        "usage_bit": binding["usage_bit"], "old_bit": binding["old_bit"],
        "requested_bit": binding["requested_bit"], "binding_status": "partial_binding",
        "scope": binding["scope"], "applicability": "not_established",
        "exercise": "missed", "status": "not_applicable", "issues": [],
        "witness_indices": None, "protocols": [],
        "unbound_clauses": ["initialized transient objects", "persistent objects",
                            "attribute/key-material preservation", "handleFlags",
                            "reserved/undefined usage bits", "fault/recovery behavior"],
    }
    bit = binding["usage_bit"]
    saw_candidate = False
    for restrict_index in range(1, len(steps)):
        before_index = restrict_index - 1
        action, before_action = steps[restrict_index], steps[before_index]
        if (action["op"] != "restrict" or before_action["op"] != "info"
                or before_action["slot"] != action["slot"]
                or ((action["usage"] & bit) != 0) != bool(binding["requested_bit"])):
            continue
        saw_candidate = True
        if before_index >= len(observations):
            continue
        before = observations[before_index]
        if before["outcome"] != "return" or before["api_result"] != 0:
            continue
        info = before["outputs"]
        if (info.get("objectType") != 0xA0000010 or info.get("maxObjectSize") != 128
                or info.get("objectSize") != 0 or info.get("dataSize") != 0
                or info.get("dataPosition") != 0
                or ((info.get("objectUsage", 0) & bit) != 0) != bool(binding["old_bit"])):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"before_info": before_index, "restrict": restrict_index,
                                        "after_info": None}}
        result["protocols"].append(protocol)
        if restrict_index >= len(observations):
            protocol["issues"] = [{"field": "observation", "message": "Restrict response missing"}]
            continue
        restricted = observations[restrict_index]
        if restricted["outcome"] == "panic" or restricted["api_result"] != 0:
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"] = [{"step": restrict_index, "field": "restrict_response",
                                   "expected": {"outcome": "return", "api_result": 0},
                                   "actual": restricted,
                                   "message": "Applicable normal transient restriction must return SUCCESS"}]
            continue
        after_index = restrict_index + 1
        if (after_index >= len(steps) or steps[after_index]["op"] != "info"
                or steps[after_index]["slot"] != action["slot"]):
            protocol["issues"] = [{"field": "observation", "message": "No same-object post-Info probe in this input"}]
            continue
        protocol["witness_indices"]["after_info"] = after_index
        if after_index >= len(observations):
            protocol["issues"] = [{"step": after_index, "field": "observation",
                                   "message": "Post-Info response missing; relation was not evaluated"}]
            continue
        after = observations[after_index]
        protocol.update({"exercise": "achieved", "status": "pass"})
        if after["outcome"] != "return" or after["api_result"] != 0:
            protocol["status"] = "fail"
            protocol["issues"].append({"step": after_index, "field": "post_info_response",
                                       "expected": {"outcome": "return", "api_result": 0},
                                       "actual": after,
                                       "message": "The valid transient object must remain observable"})
            continue
        after_info = after["outputs"]
        expected_usage = info["objectUsage"] & action["usage"] & mask
        if after_info["objectUsage"] != expected_usage:
            protocol["issues"].append({"step": after_index, "field": "outputs.objectUsage",
                                       "expected": expected_usage, "actual": after_info["objectUsage"],
                                       "message": "GP 5.5.2 requires usage_after = usage_before AND requestedUsage"})
        for field in INFO_OUTPUT_LIMITS:
            if field != "objectUsage" and after_info[field] != info[field]:
                protocol["issues"].append({"step": after_index, "field": f"outputs.{field}",
                                           "expected": info[field], "actual": after_info[field],
                                           "message": "Restrict must preserve other observable object metadata"})
        if protocol["issues"]:
            protocol["status"] = "fail"
    if result["protocols"]:
        protocols = result["protocols"]
        result["applicability"] = "established"
        result["exercise"] = ("achieved" if any(p["exercise"] == "achieved" for p in protocols)
                              else "unknown")
        failures = [p for p in protocols if p["status"] == "fail"]
        incomplete = [p for p in protocols if p["status"] == "inconclusive"]
        result["status"] = "fail" if failures else "inconclusive" if incomplete or capture_error else "pass"
        representative = failures[0] if failures else incomplete[0] if incomplete else protocols[-1]
        result["witness_indices"] = representative["witness_indices"]
        result["issues"] = [{**issue, "protocol_index": index}
                            for index, p in enumerate(protocols) for issue in p["issues"]]
        if capture_error:
            result["issues"].append({"field": "observation", "message": capture_error,
                                     "detail": "A relation match cannot certify an invalid capture"})
        result["protocol_counts"] = {
            "applicable": len(protocols),
            "completed": sum(p["exercise"] == "achieved" for p in protocols),
            "passed": sum(p["status"] == "pass" for p in protocols),
            "failed": len(failures), "incomplete": len(incomplete)}
        return result
    if result["applicability"] != "established" and capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown", "status": "inconclusive"})
        result["issues"] = [{"field": "observation", "message": capture_error}]
    elif result["applicability"] != "established":
        result["reason"] = ("before_info_did_not_establish_bound_scope" if saw_candidate
                            else "no_matching_usage_transition_input_protocol")
    return result


def validate_reset_binding(binding: Any, steps: list[dict], context: str) -> dict:
    """Accept the observed, uninitialized-object subset of GP 5.6.3 only."""
    if not isinstance(binding, dict):
        raise InputError(f"{context}: usage-reset requires requirement_binding")
    if (binding.get("template") != "state_transition"
            or binding.get("api") != USAGE_RESET_API
            or binding.get("instance_id") != USAGE_RESET_INSTANCE
            or binding.get("source_case_id") != USAGE_RESET_CASE
            or binding.get("status") != "partial_binding"):
        raise InputError(f"{context}: unsupported Reset binding or scope status")
    bit = binding.get("usage_bit")
    if type(bit) is not int or bit not in USAGE_BITS:
        raise InputError(f"{context}: usage_bit must be one GP-defined bit in 0x7f")
    if not isinstance(binding.get("scope"), dict) or not binding["scope"]:
        raise InputError(f"{context}: partial Reset binding must declare its scope")
    for name in ("catalog_sha256", "case_semantic_sha256"):
        value = binding.get(name)
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise InputError(f"{context}: missing or malformed {name}")
    slots = set()
    for index, step in enumerate(steps):
        if step.get("op") not in {"alloc", "info", "restrict", "reset"}:
            raise InputError(f"{context}[{index}]: API outside the partial Reset backend")
        if type(step.get("slot")) is not int or step["slot"] < 0:
            raise InputError(f"{context}[{index}]: usage-reset requires a nonnegative handle slot")
        slots.add(step["slot"])
        if step["op"] == "alloc" and (step.get("object_type") != 0xA0000010 or step.get("bits") != 128):
            raise InputError(f"{context}[{index}]: usage-reset supports only AES-128 allocation")
        if step["op"] == "restrict":
            usage = step.get("usage")
            if "usage_ref" in step or type(usage) is not int or not 0 <= usage <= 0x7F:
                raise InputError(f"{context}[{index}]: literal GP-defined usage mask required")
    if len(slots) != 1:
        raise InputError(f"{context}: usage-reset supports one object slot")
    return binding


def assess_usage_reset(binding: dict, steps: list[dict], observations: list[dict],
                       mask: int = 0x7F, capture_error: str | None = None) -> dict:
    """Check every applicable observed Reset protocol against GP 5.6.3.

    The before snapshot establishes an uninitialized AES-128 object with the
    selected usage bit clear. Correct post-state is an oracle assertion, never
    an exercise filter. Only the seven defined usage bits and public metadata
    are covered; key erasure and initialized/persistent objects stay unbound.
    """
    validate_reset_binding(binding, steps, "requirement")
    result = {
        "template": binding["template"], "api": binding["api"],
        "source_case_id": binding["source_case_id"], "instance_id": binding["instance_id"],
        "usage_bit": binding["usage_bit"], "binding_status": "partial_binding",
        "scope": binding["scope"], "applicability": "not_established",
        "exercise": "missed", "status": "not_applicable", "issues": [],
        "witness_indices": None, "protocols": [],
        "unbound_clauses": ["initialized transient objects", "persistent objects",
                            "key-material destruction and re-population", "attributes",
                            "handleFlags", "full 32-bit/reserved usage domain",
                            "fault/recovery behavior"],
    }
    bit = binding["usage_bit"]
    saw_candidate = False
    for reset_index in range(1, len(steps)):
        before_index = reset_index - 1
        action, before_action = steps[reset_index], steps[before_index]
        if (action["op"] != "reset" or before_action["op"] != "info"
                or before_action["slot"] != action["slot"]):
            continue
        saw_candidate = True
        if before_index >= len(observations):
            continue
        before = observations[before_index]
        if before["outcome"] != "return" or before["api_result"] != 0:
            continue
        info = before["outputs"]
        if (info.get("objectType") != 0xA0000010 or info.get("maxObjectSize") != 128
                or info.get("objectSize") != 0 or info.get("dataSize") != 0
                or info.get("dataPosition") != 0
                or (info.get("objectUsage", mask) & bit) != 0):
            continue
        protocol = {"applicability": "established", "exercise": "unknown",
                    "status": "inconclusive", "issues": [],
                    "witness_indices": {"before_info": before_index, "reset": reset_index,
                                        "after_info": None}}
        result["protocols"].append(protocol)
        if reset_index >= len(observations):
            protocol["issues"] = [{"field": "observation", "message": "Reset response missing"}]
            continue
        reset = observations[reset_index]
        if reset["outcome"] != "return" or reset["api_result"] is not None:
            protocol.update({"exercise": "achieved", "status": "fail"})
            protocol["issues"] = [{"step": reset_index, "field": "reset_response",
                                   "expected": {"outcome": "return", "api_result": None},
                                   "actual": reset,
                                   "message": "Applicable Reset must return normally as a void API"}]
            continue
        after_index = reset_index + 1
        if (after_index >= len(steps) or steps[after_index]["op"] != "info"
                or steps[after_index]["slot"] != action["slot"]):
            protocol["issues"] = [{"field": "observation", "message": "No same-object post-Info probe in this input"}]
            continue
        protocol["witness_indices"]["after_info"] = after_index
        if after_index >= len(observations):
            protocol["issues"] = [{"step": after_index, "field": "observation",
                                   "message": "Post-Info response missing; Reset relation was not evaluated"}]
            continue
        after = observations[after_index]
        protocol.update({"exercise": "achieved", "status": "pass"})
        if after["outcome"] != "return" or after["api_result"] != 0:
            protocol["status"] = "fail"
            protocol["issues"].append({"step": after_index, "field": "post_info_response",
                                       "expected": {"outcome": "return", "api_result": 0},
                                       "actual": after,
                                       "message": "The reset transient object must remain observable"})
            continue
        after_info = after["outputs"]
        if after_info["objectUsage"] & mask != mask:
            protocol["issues"].append({"step": after_index, "field": "outputs.objectUsage",
                                       "expected": mask, "actual": after_info["objectUsage"] & mask,
                                       "message": "GP 5.6.3 requires every observed defined usage bit restored"})
        for field in INFO_OUTPUT_LIMITS:
            if field != "objectUsage" and after_info[field] != info[field]:
                protocol["issues"].append({"step": after_index, "field": f"outputs.{field}",
                                           "expected": info[field], "actual": after_info[field],
                                           "message": "Reset preserves the allocated container and empty-object metadata"})
        if protocol["issues"]:
            protocol["status"] = "fail"
    if result["protocols"]:
        protocols = result["protocols"]
        result["applicability"] = "established"
        result["exercise"] = "achieved" if any(p["exercise"] == "achieved" for p in protocols) else "unknown"
        failures = [p for p in protocols if p["status"] == "fail"]
        incomplete = [p for p in protocols if p["status"] == "inconclusive"]
        result["status"] = "fail" if failures else "inconclusive" if incomplete or capture_error else "pass"
        representative = failures[0] if failures else incomplete[0] if incomplete else protocols[-1]
        result["witness_indices"] = representative["witness_indices"]
        result["issues"] = [{**issue, "protocol_index": index}
                            for index, p in enumerate(protocols) for issue in p["issues"]]
        if capture_error:
            result["issues"].append({"field": "observation", "message": capture_error,
                                     "detail": "A relation match cannot certify an invalid capture"})
        result["protocol_counts"] = {
            "applicable": len(protocols), "completed": sum(p["exercise"] == "achieved" for p in protocols),
            "passed": sum(p["status"] == "pass" for p in protocols), "failed": len(failures),
            "incomplete": len(incomplete)}
        return result
    if capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown", "status": "inconclusive"})
        result["issues"] = [{"field": "observation", "message": capture_error}]
    else:
        result["reason"] = ("before_info_did_not_establish_reset_scope" if saw_candidate
                            else "no_matching_usage_reset_input_protocol")
    return result


def _validate_contract_metadata(binding: Any, context: str) -> dict:
    if not isinstance(binding, dict) or binding.get("status") != "partial_binding":
        raise InputError(f"{context}: reviewed partial requirement_binding required")
    if not isinstance(binding.get("scope"), dict) or not binding["scope"]:
        raise InputError(f"{context}: a partial binding must declare its scope")
    for field in ("catalog_sha256", "case_semantic_sha256"):
        value = binding.get(field)
        if (not isinstance(value, str) or len(value) != 64
                or any(c not in "0123456789abcdef" for c in value)):
            raise InputError(f"{context}: missing or malformed {field}")
    return binding


def _validate_contract_steps(steps: list[dict], context: str,
                             allowed_slots: set[int] | None = None) -> None:
    if not isinstance(steps, list) or not steps:
        raise InputError(f"{context}: nonempty input steps required")
    for index, step in enumerate(steps):
        if (not isinstance(step, dict) or step.get("op") not in OPS
                or type(step.get("slot")) is not int or step["slot"] < -1):
            raise InputError(f"{context}[{index}]: unsupported operation or slot")
        if allowed_slots is not None and step["slot"] not in allowed_slots:
            raise InputError(f"{context}[{index}]: slot outside the declared contract fixture")
        if step["op"] == "alloc" and (step["slot"] < 0 or step.get("object_type") != 0xA0000010
                                         or step.get("bits") != 128):
            raise InputError(f"{context}[{index}]: only non-NULL AES-128 allocations are bound")
        if step["op"] == "restrict" and ("usage_ref" in step
                or type(step.get("usage")) is not int or not 0 <= step["usage"] <= 0x7F):
            raise InputError(f"{context}[{index}]: literal GP-defined usage mask required")


def _validate_watched_bit(binding: dict, context: str) -> int:
    bit = binding.get("usage_bit")
    watched = binding.get("watched_slot")
    if type(bit) is not int or bit not in USAGE_BITS:
        raise InputError(f"{context}: usage_bit must select one GP-defined bit")
    if type(watched) is not int or watched < 0:
        raise InputError(f"{context}: watched_slot must be nonnegative")
    return watched


def validate_null_response_binding(binding: Any, steps: list[dict], context: str) -> dict:
    _validate_contract_metadata(binding, context)
    api = binding.get("api")
    if (api not in NULL_RESPONSE_APIS or binding.get("template") != "terminal_response"
            or binding.get("source_case_id") != f"GP131-{api}-invalid_handle"
            or binding.get("instance_id") != f"GP131-INSTANCE::{api}::terminal_response"):
        raise InputError(f"{context}: unsupported NULL response contract")
    _validate_contract_steps(steps, context)
    return binding


def validate_null_noop_binding(binding: Any, steps: list[dict], context: str) -> dict:
    _validate_contract_metadata(binding, context)
    api = binding.get("api")
    if api not in NULL_NOOP_APIS:
        raise InputError(f"{context}: unsupported NULL no-op API")
    template = NULL_NOOP_APIS[api][1]
    if (binding.get("template") != template or binding.get("source_case_id") != f"GP131-{api}-null_noop"
            or binding.get("instance_id") != f"GP131-INSTANCE::{api}::{template}"):
        raise InputError(f"{context}: unsupported NULL no-op contract")
    watched = _validate_watched_bit(binding, context)
    _validate_contract_steps(steps, context, {-1, watched})
    return binding


def validate_object_independence_binding(binding: Any, steps: list[dict], context: str) -> dict:
    _validate_contract_metadata(binding, context)
    api = binding.get("api")
    if (api not in ISOLATION_APIS or binding.get("template") != "data_relation"
            or binding.get("source_case_id") != f"DERIVED-GP131-{api}-other_object_metadata"
            or binding.get("instance_id") != f"DERIVED-INSTANCE::{api}::object-independence"):
        raise InputError(f"{context}: unsupported derived object-independence contract")
    watched = _validate_watched_bit(binding, context)
    actor = binding.get("actor_slot")
    if type(actor) is not int or actor < 0 or actor == watched:
        raise InputError(f"{context}: actor_slot and watched_slot must be distinct nonnegative slots")
    source_ids, hashes = binding.get("source_case_ids"), binding.get("source_semantic_hashes")
    if (not isinstance(source_ids, list) or not source_ids
            or any(not isinstance(s, str) or not s.startswith("GP131-") for s in source_ids)
            or len(set(source_ids)) != len(source_ids)
            or not isinstance(hashes, dict) or set(hashes) != set(source_ids)):
        raise InputError(f"{context}: derived obligation must name its source contracts and fingerprints")
    for value in hashes.values():
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise InputError(f"{context}: malformed derived source fingerprint")
    _validate_contract_steps(steps, context, {actor, watched})
    return binding


def _contract_assessment(binding: dict, unbound: list[str]) -> dict:
    keys = ("template", "api", "source_case_id", "instance_id", "usage_bit", "actor_slot", "watched_slot")
    return {**{key: binding[key] for key in keys if key in binding},
            "binding_status": "partial_binding", "scope": binding["scope"],
            "applicability": "not_established", "exercise": "missed", "status": "not_applicable",
            "issues": [], "witness_indices": None, "protocols": [], "unbound_clauses": unbound}


def _finish_contract_assessment(result: dict, capture_error: str | None,
                                reason: str) -> dict:
    protocols = result["protocols"]
    if protocols:
        failures = [p for p in protocols if p["status"] == "fail"]
        incomplete = [p for p in protocols if p["status"] == "inconclusive"]
        result["applicability"] = "established"
        result["exercise"] = "achieved" if any(p["exercise"] == "achieved" for p in protocols) else "unknown"
        result["status"] = ("fail" if failures else "inconclusive"
                            if incomplete or capture_error or result.get("precondition_issues") else "pass")
        selected = failures[0] if failures else incomplete[0] if incomplete else protocols[-1]
        result["witness_indices"] = selected["witness_indices"]
        result["issues"] = [{**issue, "protocol_index": number}
                            for number, p in enumerate(protocols) for issue in p["issues"]]
        result["protocol_counts"] = {
            "applicable": len(protocols), "completed": sum(p["exercise"] == "achieved" for p in protocols),
            "passed": sum(p["status"] == "pass" for p in protocols),
            "failed": len(failures), "incomplete": len(incomplete)}
        if capture_error:
            result["issues"].append({"field": "observation", "message": capture_error,
                                     "detail": "A relation match cannot certify invalid capture"})
    elif capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown", "status": "inconclusive"})
        result["issues"] = [{"field": "observation", "message": capture_error}]
    else:
        result["reason"] = reason
    return result


def assess_null_response(binding: dict, steps: list[dict], observations: list[dict],
                         mask: int = 0x7F, capture_error: str | None = None) -> dict:
    """NULL is the fixture; actual Panic is an assertion, not an exercise filter."""
    validate_null_response_binding(binding, steps, "requirement")
    result = _contract_assessment(binding, ["stale, foreign and arbitrary non-NULL handles",
                                           "non-NULL pointer and hardware error conditions"])
    op = NULL_RESPONSE_APIS[binding["api"]]
    for index, action in enumerate(steps):
        if action["op"] != op or action["slot"] != -1:
            continue
        p = {"applicability": "established", "exercise": "unknown", "status": "inconclusive",
             "issues": [], "witness_indices": {"null_call": index}}
        result["protocols"].append(p)
        if index >= len(observations):
            p["issues"] = [{"step": index, "field": "observation", "message": "NULL call response missing"}]
            continue
        response = observations[index]
        p.update({"exercise": "achieved", "status": "pass" if response["outcome"] == "panic" else "fail"})
        if p["status"] == "fail":
            p["issues"] = [{"step": index, "field": "null_response", "expected": "panic", "actual": response,
                             "message": "This explicit NULL handle condition requires TA Panic"}]
    return _finish_contract_assessment(result, capture_error, "no_selected_NULL_call")


def _watched_before(observation: dict, bit: int, mask: int) -> bool:
    if observation["outcome"] != "return" or observation["api_result"] != 0:
        return False
    info = observation["outputs"]
    return (info.get("objectType") == 0xA0000010 and info.get("maxObjectSize") == 128
            and info.get("objectSize") == 0 and info.get("dataSize") == 0
            and info.get("dataPosition") == 0 and (info.get("objectUsage", mask) & bit) == 0)


def _observed_allocations_before(steps: list[dict], observations: list[dict], limit: int) -> dict[int, int]:
    """Track independent successful allocation generations, not private handle bytes.

    Failed allocation preserves an old binding, as the CA/TA IR does. Normal
    Free drops a live binding. No hidden state transition is predicted here.
    """
    live = {}
    for index, action in enumerate(steps[:limit]):
        if index >= len(observations):
            break
        o = observations[index]
        if o["outcome"] == "panic":
            break
        if action["op"] == "alloc" and o["outcome"] == "return" and o["api_result"] == 0:
            live[action["slot"]] = index
        elif action["op"] == "free" and o["outcome"] == "return" and o["api_result"] is None:
            live.pop(action["slot"], None)
    return live


def _assess_watched_metadata(binding: dict, steps: list[dict], observations: list[dict],
                              mask: int, capture_error: str | None, isolation: bool) -> dict:
    api = binding["api"]
    op = ISOLATION_APIS[api] if isolation else NULL_NOOP_APIS[api][0]
    actor = binding["actor_slot"] if isolation else -1
    watched = binding["watched_slot"]
    unbound = ["attributes and key material", "initialized/persistent objects", "handleFlags",
               "reserved/full 32-bit usage", "resource accounting and memory zeroization"]
    unbound += (["actor post-state correctness", "private handle identity; only independent logical allocations are tracked"]
                if isolation else ["all unobserved internal or global state"])
    result = _contract_assessment(binding, unbound)
    result["precondition_issues"] = []
    for index in range(1, len(steps)):
        before_index = index - 1
        action, before_action = steps[index], steps[before_index]
        if (action["op"] != op or action["slot"] != actor
                or before_action["op"] != "info" or before_action["slot"] != watched):
            continue
        if before_index >= len(observations) or not _watched_before(observations[before_index], binding["usage_bit"], mask):
            continue
        generations = None
        if isolation:
            live = _observed_allocations_before(steps, observations, index)
            if (actor not in live or watched not in live or live[actor] == live[watched]):
                result["precondition_issues"].append({"step": index, "field": "independent_live_allocations",
                    "message": "The actual prefix does not establish two independently allocated live bindings",
                    "live_allocation_generations": live})
                continue
            generations = {"actor": live[actor], "watched": live[watched]}
        p = {"applicability": "established", "exercise": "unknown", "status": "inconclusive",
             "issues": [], "witness_indices": {"before_info": before_index, "actor_call" if isolation else "null_call": index,
                                                 "after_info": None}}
        if generations is not None:p["allocation_generations"] = generations
        result["protocols"].append(p)
        if index >= len(observations):
            p["issues"] = [{"step": index, "field": "observation", "message": "Target API response missing"}]
            continue
        response = observations[index]
        wanted = 0 if op == "restrict" else None
        if response["outcome"] != "return" or response["api_result"] != wanted:
            p.update({"exercise": "achieved", "status": "fail"})
            p["issues"] = [{"step": index, "field": "actor_response" if isolation else "null_noop_response",
                             "expected": {"outcome": "return", "api_result": wanted}, "actual": response,
                             "message": "The scoped valid API call must return normally with its defined return form"}]
            continue
        after_index = index + 1
        if (after_index >= len(steps) or steps[after_index]["op"] != "info"
                or steps[after_index]["slot"] != watched):
            p["issues"] = [{"field": "observation", "message": "No same-watched-object post-Info probe in this input"}]
            continue
        p["witness_indices"]["after_info"] = after_index
        if after_index >= len(observations):
            p["issues"] = [{"step": after_index, "field": "observation", "message": "Watched post-Info response missing"}]
            continue
        after = observations[after_index]
        p.update({"exercise": "achieved", "status": "pass"})
        if after["outcome"] != "return" or after["api_result"] != 0:
            p["status"] = "fail"
            p["issues"] = [{"step": after_index, "field": "post_info_response",
                             "expected": {"outcome": "return", "api_result": 0}, "actual": after,
                             "message": "The separate watched object must remain observable"}]
            continue
        before_info, after_info = observations[before_index]["outputs"], after["outputs"]
        for field in INFO_OUTPUT_LIMITS:
            actual, expected = after_info[field], before_info[field]
            if field == "objectUsage":actual, expected = actual & mask, expected & mask
            if actual != expected:
                p["issues"].append({"step": after_index, "field": f"outputs.{field}",
                                     "expected": expected, "actual": actual,
                                     "message": "A NULL no-op or operation on another object must preserve watched metadata"})
        if p["issues"]:p["status"] = "fail"
    return _finish_contract_assessment(result, capture_error,
        "independent_actor_liveness_not_established" if result["precondition_issues"]
        else "no_applicable_watched_metadata_protocol")


def assess_null_noop(binding: dict, steps: list[dict], observations: list[dict],
                      mask: int = 0x7F, capture_error: str | None = None) -> dict:
    validate_null_noop_binding(binding, steps, "requirement")
    return _assess_watched_metadata(binding, steps, observations, mask, capture_error, False)


def assess_object_independence(binding: dict, steps: list[dict], observations: list[dict],
                                mask: int = 0x7F, capture_error: str | None = None) -> dict:
    validate_object_independence_binding(binding, steps, "requirement")
    return _assess_watched_metadata(binding, steps, observations, mask, capture_error, True)


POPULATE_COPY_CASE = "GP131-TEE_PopulateTransientObject-populate_copies_material"
POPULATE_COPY_SHA256 = "fbf643e50e0b166d2805f7916c60d94c9092735f89fac3b1a66ea404124af7fc"
POPULATE_TWICE_CASE = "GP131-TEE_PopulateTransientObject-not_uninitialized_transient"
POPULATE_TWICE_SHA256 = "04379b975f8b0f9c69c57ea651e43f975f0ae109d5bad73d3bac0b6a0547024a"
POPULATE_RESET_SHA256 = "b536f8338adeafd93cf37a4252f93d4a880f3431277e60315632eb7bf894ba92"


def _populate_key_size(action: dict, context: str) -> int:
    value = action.get("key_hex")
    if (not isinstance(value, str) or len(value) not in {32, 48, 64}
            or any(c not in "0123456789abcdefABCDEF" for c in value)):
        raise InputError(f"{context}: explicit 16/24/32-byte hexadecimal AES key required")
    return len(value) * 4


def _validate_populate_binding(binding: Any, steps: list[dict], context: str,
                                lifecycle: bool) -> dict:
    _validate_contract_metadata(binding, context)
    source = USAGE_RESET_CASE if lifecycle else POPULATE_TWICE_CASE
    api = USAGE_RESET_API if lifecycle else "TEE_PopulateTransientObject"
    template = "state_transition" if lifecycle else "terminal_response"
    digest = POPULATE_RESET_SHA256 if lifecycle else POPULATE_TWICE_SHA256
    if (binding.get("source_case_id") != source or binding.get("api") != api
            or binding.get("template") != template
            or binding.get("instance_id") != f"GP131-INSTANCE::{api}::{template}"
            or binding.get("case_semantic_sha256") != digest):
        raise InputError(f"{context}: unsupported scoped Populate contract")
    watched = binding.get("watched_slot")
    if type(watched) is not int or watched < 0:
        raise InputError(f"{context}: a non-NULL watched_slot is required")
    if lifecycle and (type(binding.get("usage_bit")) is not int or binding["usage_bit"] not in USAGE_BITS):
        raise InputError(f"{context}: lifecycle requires one GP-defined usage bit")
    anchors, hashes = binding.get("source_case_ids"), binding.get("source_semantic_hashes")
    reviewed = {source: digest}
    if lifecycle:
        reviewed[POPULATE_COPY_CASE] = POPULATE_COPY_SHA256
    if (not isinstance(anchors, list) or any(not isinstance(a, str) for a in anchors)
            or len(set(anchors)) != len(anchors)
            or not isinstance(hashes, dict) or set(hashes) != set(anchors)
            or not set(reviewed) <= set(anchors)
            or any(hashes.get(k) != v for k, v in reviewed.items())):
        raise InputError(f"{context}: reviewed Populate source anchors and fingerprints required")
    for source_id, value in hashes.items():
        if (not isinstance(source_id, str) or not source_id.startswith("GP131-")
                or not isinstance(value, str) or len(value) != 64
                or any(c not in "0123456789abcdef" for c in value)):
            raise InputError(f"{context}: malformed Populate source fingerprint")
    if not isinstance(steps, list) or not steps:
        raise InputError(f"{context}: nonempty Populate steps required")
    for index, action in enumerate(steps):
        if (not isinstance(action, dict) or action.get("op") not in OPS
                or type(action.get("slot")) is not int or action["slot"] != watched):
            raise InputError(f"{context}[{index}]: only the declared live object is bound")
        if action["op"] == "alloc" and (action.get("object_type") != 0xA0000010
                or type(action.get("bits")) is not int or action["bits"] not in {128, 192, 256}):
            raise InputError(f"{context}[{index}]: AES-128/192/256 allocation required")
        if action["op"] == "restrict" and ("usage_ref" in action
                or type(action.get("usage")) is not int or not 0 <= action["usage"] <= 0x7f):
            raise InputError(f"{context}[{index}]: literal GP usage mask required")
        if action["op"] == "populate":
            _populate_key_size(action, f"{context}[{index}]")
    maxima = [a["bits"] for a in steps if a["op"] == "alloc"]
    sizes = [_populate_key_size(a, context) for a in steps if a["op"] == "populate"]
    if not maxima or not sizes or max(sizes) > min(maxima):
        raise InputError(f"{context}: this contract isolates valid key sizes within every declared allocation maximum")
    return binding


def validate_populate_lifecycle_binding(binding: Any, steps: list[dict], context: str) -> dict:
    return _validate_populate_binding(binding, steps, context, True)


def validate_populate_twice_binding(binding: Any, steps: list[dict], context: str) -> dict:
    return _validate_populate_binding(binding, steps, context, False)


def _successful_population_before(steps: list[dict], observations: list[dict], limit: int,
                                  watched: int) -> tuple[int, int] | None:
    """Establish actual successful allocation/Populate since the last lifecycle boundary.

    This tracks public successes for applicability, not a predicted object state.
    Failed allocations preserve the old binding, matching the existing IR policy.
    """
    allocation = population = None
    for index, action in enumerate(steps[:limit]):
        if index >= len(observations):
            break
        o = observations[index]
        if o["outcome"] == "panic":
            break
        if action["slot"] != watched:
            continue
        if action["op"] == "alloc" and o["outcome"] == "return" and o["api_result"] == 0:
            allocation, population = index, None
        elif action["op"] == "free" and o["outcome"] == "return" and o["api_result"] is None:
            allocation = population = None
        elif action["op"] == "reset":
            population = None
        elif (action["op"] == "populate" and allocation is not None
                and o["outcome"] == "return" and o["api_result"] == 0):
            population = index
    return None if allocation is None or population is None else (population, allocation)


def _populate_response_issue(protocol: dict, observation: dict, index: int,
                              expected_result: int | None, field: str) -> bool:
    if observation["outcome"] == "return" and observation["api_result"] == expected_result:
        return False
    protocol["status"] = "fail"
    protocol["exercise"] = "achieved"
    protocol["issues"].append({"step": index, "field": field,
        "expected": {"outcome": "return", "api_result": expected_result}, "actual": observation,
        "message": "The scoped valid lifecycle API must return in its defined form"})
    return True


def _populate_metadata_issues(protocol: dict, observation: dict, index: int,
                               before: dict, size: int, mask: int) -> None:
    for field in INFO_OUTPUT_LIMITS:
        actual = observation["outputs"][field]
        expected = size if field == "objectSize" else mask if field == "objectUsage" else before[field]
        if field == "objectUsage":
            actual &= mask
        if actual != expected:
            protocol["status"] = "fail"
            protocol["issues"].append({"step": index, "field": f"outputs.{field}",
                "expected": expected, "actual": actual,
                "message": "Reset/repopulation must expose the GP-defined size, restored usage and preserved container"})


def assess_populate_lifecycle(binding: dict, steps: list[dict], observations: list[dict],
                               mask: int = 0x7f, capture_error: str | None = None) -> dict:
    """Reset an actually initialized object, then populate distinct explicit material.

    Size/rights/returns are observable contracts; this is not a memory zeroization
    or full attribute-copy proof. Unexpected target outcomes are assertions, never
    filtered out as an unexercised fixture.
    """
    validate_populate_lifecycle_binding(binding, steps, "requirement")
    result = _contract_assessment(binding, ["key bytes and internal zeroization", "handleFlags",
        "persistent objects", "reserved usage bits", "full source-case completion"])
    watched, bit = binding["watched_slot"], binding["usage_bit"]
    for index in range(1, len(steps)):
        before_index = index - 1
        if steps[index]["op"] != "reset" or steps[before_index]["op"] != "info":
            continue
        first = _successful_population_before(steps, observations, before_index, watched)
        if first is None or before_index >= len(observations):
            continue
        before_observation = observations[before_index]
        if before_observation["outcome"] != "return" or before_observation["api_result"] != 0:
            continue
        before = before_observation["outputs"]
        if before["objectUsage"] & bit:
            continue
        first_index, allocation_index = first
        p = {"applicability": "established", "exercise": "unknown", "status": "inconclusive",
             "issues": [], "witness_indices": {"allocation": allocation_index,
                "first_populate": first_index, "before_info": before_index, "reset": index,
                "reset_info": None, "second_populate": None, "after_info": None}}
        result["protocols"].append(p)
        expected_before = {"objectType": 0xa0000010,
            "maxObjectSize": steps[allocation_index]["bits"],
            "objectSize": _populate_key_size(steps[first_index], "first Populate"),
            "objectUsage": before["objectUsage"] & mask, "dataSize": 0, "dataPosition": 0}
        for field, wanted in expected_before.items():
            actual = before[field] & mask if field == "objectUsage" else before[field]
            if actual != wanted:
                p["status"] = "fail"
                p["issues"].append({"step": before_index, "field": f"outputs.{field}",
                    "expected": wanted, "actual": actual,
                    "message": "Initialized metadata must follow the successful allocation and explicit AES attribute length"})
        if index >= len(observations):
            p["issues"].append({"step": index, "field": "observation", "message": "Reset response missing"})
            continue
        if _populate_response_issue(p, observations[index], index, None, "reset_response"):
            continue
        after_reset, second_index, final_index = index + 1, index + 2, index + 3
        if after_reset >= len(steps) or steps[after_reset]["op"] != "info":
            p["issues"].append({"field": "observation", "message": "Reset post-Info input missing"})
            continue
        p["witness_indices"]["reset_info"] = after_reset
        if after_reset >= len(observations):
            p["issues"].append({"step": after_reset, "field": "observation", "message": "Reset post-Info response missing"})
            continue
        if _populate_response_issue(p, observations[after_reset], after_reset, 0, "reset_info_response"):
            continue
        _populate_metadata_issues(p, observations[after_reset], after_reset, expected_before, 0, mask)
        if second_index >= len(steps) or steps[second_index]["op"] != "populate":
            p["issues"].append({"field": "observation", "message": "Repopulation input missing"})
            continue
        if steps[second_index]["key_hex"].lower() == steps[first_index]["key_hex"].lower():
            p["issues"].append({"field": "input", "message": "The scoped fixture requires distinct first/second key material"})
            continue
        p["witness_indices"]["second_populate"] = second_index
        if second_index >= len(observations):
            p["issues"].append({"step": second_index, "field": "observation", "message": "Repopulation response missing"})
            continue
        if _populate_response_issue(p, observations[second_index], second_index, 0, "populate_response"):
            continue
        if final_index >= len(steps) or steps[final_index]["op"] != "info":
            p["issues"].append({"field": "observation", "message": "Final Info input missing"})
            continue
        p["witness_indices"]["after_info"] = final_index
        if final_index >= len(observations):
            p["issues"].append({"step": final_index, "field": "observation", "message": "Final Info response missing"})
            continue
        p["exercise"] = "achieved"
        if _populate_response_issue(p, observations[final_index], final_index, 0, "final_info_response"):
            continue
        if p["status"] != "fail":
            p["status"] = "pass"
        _populate_metadata_issues(p, observations[final_index], final_index, expected_before,
                                  _populate_key_size(steps[second_index], "second Populate"), mask)
    return _finish_contract_assessment(result, capture_error, "no_initialized_Reset_repopulation_protocol")


def assess_populate_twice(binding: dict, steps: list[dict], observations: list[dict],
                           mask: int = 0x7f, capture_error: str | None = None) -> dict:
    """A second Populate without Reset must Panic, even if a weak model returns."""
    validate_populate_twice_binding(binding, steps, "requirement")
    result = _contract_assessment(binding, ["persistent/non-transient destination partition",
        "key material and zeroization", "other invalid attribute/Panic conditions"])
    watched = binding["watched_slot"]
    for index, action in enumerate(steps):
        if action["op"] != "populate":
            continue
        first = _successful_population_before(steps, observations, index, watched)
        if first is None:
            continue
        p = {"applicability": "established", "exercise": "unknown", "status": "inconclusive", "issues": [],
             "witness_indices": {"allocation": first[1], "first_populate": first[0], "second_populate": index}}
        result["protocols"].append(p)
        if index >= len(observations):
            p["issues"] = [{"step": index, "field": "observation", "message": "Second Populate response missing"}]
            continue
        p.update({"exercise": "achieved", "status": "pass" if observations[index]["outcome"] == "panic" else "fail"})
        if p["status"] == "fail":
            p["issues"] = [{"step": index, "field": "second_populate_response", "expected": "panic",
                            "actual": observations[index], "message": "Already initialized transient destination requires Panic"}]
    return _finish_contract_assessment(result, capture_error, "no_successfully_initialized_duplicate_Populate")


def validate_operation_null_binding(binding: Any, steps: list[dict], context: str) -> dict:
    if not isinstance(binding, dict):
        raise InputError(f"{context}: operation-null-noop binding must be an object")
    if (binding.get("source_case_id") != "GP131-TEE_FreeOperation-null_noop"
            or binding.get("api") != "TEE_FreeOperation"
            or binding.get("template") != "resource_lifecycle"
            or binding.get("instance_id") != "GP131-INSTANCE::TEE_FreeOperation::resource_lifecycle"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict)):
        raise InputError(f"{context}: unreviewed operation-null-noop fixture")
    slot = binding.get("watched_slot")
    if type(slot) is not int or not 0 <= slot <= 15:
        raise InputError(f"{context}: invalid watched operation slot")
    if not isinstance(steps, list) or any(action.get("op") not in {"op_alloc", "op_info", "op_free"}
                                          for action in steps):
        raise InputError(f"{context}: unsupported operation-null-noop sequence")
    return binding


def _validate_crypto_source_binding(binding: Any, steps: list[dict], context: str,
                                    source_id: str, api: str, template: str) -> dict:
    if (not isinstance(binding, dict) or binding.get("source_case_id") != source_id
            or binding.get("api") != api or binding.get("template") != template
            or binding.get("instance_id") != f"GP131-INSTANCE::{api}::{template}"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict)):
        raise InputError(f"{context}: unreviewed crypto source binding")
    for name in ("watched_slot", "actor_slot"):
        slot = binding.get(name)
        if type(slot) is not int or not 0 <= slot <= 15:
            raise InputError(f"{context}: invalid {name}")
    if not isinstance(steps, list) or not steps or any(not isinstance(step, dict) for step in steps):
        raise InputError(f"{context}: invalid crypto call sequence")
    return binding


def validate_operation_same_key_binding(binding: Any, steps: list[dict], context: str) -> dict:
    return _validate_crypto_source_binding(
        binding, steps, context, "GP131-TEE_SetOperationKey2-same_object",
        "TEE_SetOperationKey2", "return_contract")


def validate_operation_copy_incompatible_binding(binding: Any, steps: list[dict],
                                                 context: str) -> dict:
    selected = _validate_crypto_source_binding(
        binding, steps, context, "GP131-TEE_CopyOperation-incompatible_handles",
        "TEE_CopyOperation", "terminal_response")
    if selected.get("reason") != "mode_mismatch":
        raise InputError(f"{context}: mode-mismatch partition required")
    return selected


def validate_operation_copy_oversize_binding(binding: Any, steps: list[dict],
                                             context: str) -> dict:
    selected = _validate_crypto_source_binding(
        binding, steps, context, "GP131-TEE_CopyOperation-incompatible_handles",
        "TEE_CopyOperation", "terminal_response")
    if selected.get("reason") != "source_key_exceeds_destination_max":
        raise InputError(f"{context}: oversized-source-key partition required")
    return selected


def _validate_new_source_binding(binding: Any, steps: list[dict], context: str,
                                 card_id: str, api: str, required_op: str) -> dict:
    if (not isinstance(binding, dict) or binding.get("source_case_id") != card_id
            or binding.get("api") != api or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]
            or type(binding.get("watched_slot")) is not int
            or binding["watched_slot"] < 0):
        raise InputError(f"{context}: missing reviewed {api} binding")
    if not any(step.get("op") == required_op and
               (step.get("slot") == binding["watched_slot"] or
                required_op == "close_object" and step.get("slot") == -1)
               for step in steps):
        raise InputError(f"{context}: reviewed {api} call is missing")
    return binding


def _source_validator(card_id: str, api: str, op: str):
    return lambda binding, steps, context: _validate_new_source_binding(
        binding, steps, context, card_id, api, op)


REQUIREMENT_ORACLES = {
    "usage-transition": (validate_requirement_binding, assess_usage_transition),
    "usage-reset": (validate_reset_binding, assess_usage_reset),
    "null-response": (validate_null_response_binding, assess_null_response),
    "null-noop": (validate_null_noop_binding, assess_null_noop),
    "object-independence": (validate_object_independence_binding, assess_object_independence),
    "populate-lifecycle": (validate_populate_lifecycle_binding, assess_populate_lifecycle),
    "populate-twice": (validate_populate_twice_binding, assess_populate_twice),
    "copy-attributes": (copy_attrs_requirement.validate_copy_attrs_binding,
                        copy_attrs_requirement.assess_copy_attrs),
    "operation-null-noop": (validate_operation_null_binding,
                            crypto_requirement_check.assess_free_operation_null),
    "operation-same-key": (validate_operation_same_key_binding,
                           crypto_requirement_check.assess_set_operation_key2_same_object),
    "operation-copy-incompatible": (validate_operation_copy_incompatible_binding,
                                    crypto_requirement_check.assess_copy_operation_incompatible),
    "operation-copy-oversize": (validate_operation_copy_oversize_binding,
                                crypto_requirement_check.assess_copy_operation_oversize),
    "close-null": (object_additional_requirement.validate_close_null_binding,
                   object_additional_requirement.assess_close_null),
    "generate-key": (object_additional_requirement.validate_generate_key_binding,
                     object_additional_requirement.assess_generate_key),
    "operation-info-initial": (_source_validator("GP131-TEE_GetOperationInfo-describe", "TEE_GetOperationInfo", "op_info"),
                               crypto_requirement_check.assess_operation_info_initial),
    "operation-copy-success": (_source_validator("GP131-TEE_CopyOperation-copy_state_and_keys", "TEE_CopyOperation", "op_copy"),
                               crypto_requirement_check.assess_copy_operation_success),
    "operation-copy-unkeyed": (_source_validator("GP131-TEE_CopyOperation-copy_state_and_keys", "TEE_CopyOperation", "op_copy"),
                               crypto_requirement_check.assess_copy_operation_unkeyed),
    "digest-short-buffer": (_source_validator("GP131-TEE_DigestDoFinal-short_nonxof", "TEE_DigestDoFinal", "digest_final"),
                            digest_requirement.assess_digest_short_buffer),
    "digest-final-hash": (_source_validator("GP131-TEE_DigestDoFinal-final_hash", "TEE_DigestDoFinal", "digest_final"),
                          digest_requirement.assess_digest_final_hash),
    "operation-reset-keyed": (_source_validator("GP131-TEE_ResetOperation-reset_preserves_keys", "TEE_ResetOperation", "op_reset"),
                              reset_requirement.assess_reset_operation_keyed),
    "object-info-initial": (object_info_requirement.validate_object_info_initial_binding,
                            object_info_requirement.assess_object_info_initial),
    "allocate-initial": (object_info_requirement.validate_allocate_initial_binding,
                         object_info_requirement.assess_allocate_initial),
    "operation-info-multiple-short": (_source_validator("GP131-TEE_GetOperationInfoMultiple-short_structure", "TEE_GetOperationInfoMultiple", "op_info_multiple"),
                                      crypto_requirement_check.assess_operation_info_multiple_short),
    "operation-info-multiple-full": (_source_validator("GP131-TEE_GetOperationInfoMultiple-describe_all_keys", "TEE_GetOperationInfoMultiple", "op_info_multiple"),
                                     crypto_requirement_check.assess_operation_info_multiple_full),
    "populate-copy": (populate_copy_requirement.validate_populate_copy_binding,
                      populate_copy_requirement.assess_populate_copy),
    "copy-material-derived": (copy_material_requirement.validate_copy_material_binding,
                              copy_material_requirement.assess_copy_material),
    "generate-key-repeated": (_source_validator("GP131-TEE_GenerateKey-not_uninitialized_transient", "TEE_GenerateKey", "generate_key"),
                              source_panic_requirement.assess_source_panic),
    "generate-key-oversized": (_source_validator("GP131-TEE_GenerateKey-unsupported_or_excessive_keysize", "TEE_GenerateKey", "generate_key"),
                               source_panic_requirement.assess_source_panic),
    "operation-reset-unkeyed": (_source_validator("GP131-TEE_ResetOperation-invalid_or_key_unset", "TEE_ResetOperation", "op_reset"),
                                source_panic_requirement.assess_source_panic),
    "operation-clear-key": (_source_validator("GP131-TEE_SetOperationKey-clear_key", "TEE_SetOperationKey", "op_set_key"),
                            clear_key_requirement.assess_clear_key),
    "digest-accumulate": (_source_validator("GP131-TEE_DigestUpdate-accumulate", "TEE_DigestUpdate", "digest_update"),
                          digest_accumulate_requirement.assess_digest_accumulate),
    "digest-extract": (_source_validator("GP131-TEE_DigestExtract-extract_stream", "TEE_DigestExtract", "digest_extract"),
                       digest_extract_requirement.assess_digest_extract),
}


# A card describes the whole source obligation. This table binds only clauses
# that the existing scoped public-observation assessors actually examine.
# The clause kinds are a closed, reviewed vocabulary, not executable prose.
SCOPED_POSTCONDITIONS = {
    "usage-transition": {
        "return": "returns_success",
        "usage": "usage_and_mask",
        "non_usage_state": "state_unchanged",
    },
    "usage-reset": {
        "return": "returns_void",
        "usage": "all_usage_bits_set",
        "container": "container_type_max_size_preserved_object_size_zero",
    },
    "null-response": {"terminal": "panics"},
    "null-noop": {
        "return": "returns_void",
        "state": "state_unchanged",
    },
    "populate-lifecycle": {
        "return": "returns_void",
        "usage": "all_usage_bits_set",
        "container": "container_type_max_size_preserved_object_size_zero",
        "repopulate": "repopulatable_with_different_material",
    },
    "populate-twice": {"terminal": "panics"},
    "operation-null-noop": {"return": "returns_void", "state": "state_unchanged"},
    "operation-same-key": {"return": "returns_error_security"},
    "operation-copy-incompatible": {"terminal": "panics"},
    "operation-copy-oversize": {"terminal": "panics"},
    "close-null": {"return": "returns_void", "state": "state_unchanged"},
    "generate-key": {"return": "returns_success"},
    "operation-info-initial": {
        "allocation_fields": "allocation_fields_reflected",
        "operation_class": "operation_class_reported",
        "key_size": "operation_key_size_reported",
        "required_usage": "required_key_usage_reported",
        "handle_state": "operation_handle_flags_reported",
    },
    "operation-copy-success": {"compatible_return": "returns_void",
                               "public_state_projection": "operation_state_copied"},
    "operation-copy-unkeyed": {"compatible_return": "returns_void",
                               "public_state_projection": "operation_state_copied"},
    "digest-short-buffer": {"return": "returns_error_short_buffer", "state": "digest_not_finalized"},
    "digest-final-hash": {"return": "returns_success", "hash": "digest_hash_matches_input"},
    "operation-reset-keyed": {"return": "returns_void",
                              "initial_state": "operation_reset_to_initial",
                              "key": "operation_key_preserved"},
    "object-info-initial": {
        "return": "returns_success",
        "type": "object_type_reported",
        "max_size": "max_object_size_reported",
        "object_size": "object_size_reported",
        "usage": "object_usage_reported",
        "data_size": "transient_data_size_zero",
        "data_position": "transient_data_position_zero",
    },
    "allocate-initial": {"return": "returns_success",
                         "uninitialized": "transient_initially_uninitialized",
                         "usage": "initial_usage_all_bits_set"},
    "operation-info-multiple-short": {"return": "returns_error_short_buffer"},
    "operation-info-multiple-full": {
        "return": "returns_success",
        "allocation_fields": "allocation_fields_reflected",
        "operation_class": "operation_class_reported",
        "digest_length": "digest_length_by_class",
        "handle_state": "operation_handle_flags_reported",
        "operation_state": "operation_state_reported",
        "key_count": "operation_key_count_reported",
        "key_info": "operation_key_information_reported",
        "size": "operation_info_size_reported",
    },
    "populate-copy": {
        "return": "returns_success",
        "attributes": "initialized_with_supplied_attributes",
        "buffers": "independent_of_caller_attribute_buffers",
    },
    "generate-key-repeated": {"terminal": "panics"},
    "generate-key-oversized": {"terminal": "panics"},
    "operation-reset-unkeyed": {"terminal": "panics"},
    "operation-clear-key": {"return": "returns_success",
                            "key": "operation_key_cleared",
                            "state": "operation_initial_after_clear"},
    "digest-accumulate": {"return": "returns_void",
                          "accumulation": "message_prefix_accumulates_in_call_order"},
    "digest-extract": {"return": "returns_success",
                       "hash": "digest_hash_matches_input"},
}


def card_semantic_sha256(card: dict) -> str:
    """Fingerprint the exact reviewed card, including unbound source clauses."""
    encoded = json.dumps(card, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_card_binding(goal: str, binding: dict, entry: dict,
                          card: dict | None, source_records: dict[str, dict]) -> None:
    """Require the scoped checker to match a reviewed GP card and its clauses.

    This validation reads only catalog/mapping/registry data and never calls
    the GP model. The actual requirement assessment uses the public API
    observation history and the existing source-reviewed protocol evaluator.
    """
    if goal not in REQUIREMENT_ORACLES:
        raise InputError(f"{goal}: no reviewed requirement checker")
    if not isinstance(binding, dict) or binding.get("status") != "partial_binding":
        raise InputError(f"{goal}: expected a reviewed partial requirement binding")
    if not isinstance(entry, dict) or entry.get("goal_family") != goal:
        raise InputError(f"{goal}: objective binding registry entry is missing")
    if entry.get("status") != "partial_binding":
        raise InputError(f"{goal}: objective binding has unsupported status")
    if goal in {"object-independence", "copy-material-derived"}:
        if card is not None or entry.get("derived_id") != binding.get("source_case_id"):
            raise InputError(f"{goal}: derived objective/card mismatch")
        anchors = entry.get("anchor_card_ids")
        if anchors != binding.get("source_case_ids"):
            raise InputError(f"{goal}: source anchors changed")
        hashes = binding.get("source_semantic_hashes")
        if not isinstance(hashes, dict):
            raise InputError(f"{goal}: source fingerprints missing")
        if "anchor_card_ids" in binding and binding["anchor_card_ids"] != anchors:
            raise InputError(f"{goal}: suite card anchors changed")
        card_hashes = binding.get("anchor_card_hashes")
        if card_hashes is not None and (
                not isinstance(card_hashes, dict) or set(card_hashes) != set(anchors)):
            raise InputError(f"{goal}: malformed card-anchor fingerprints")
        for source_id in anchors:
            record = source_records.get(source_id)
            if (not isinstance(record, dict)
                    or record.get("legacy_semantic_sha256") != hashes.get(source_id)
                    or (card_hashes is not None
                        and record.get("card_semantic_sha256") != card_hashes.get(source_id))):
                raise InputError(f"{goal}: source {source_id} changed")
        return
    source_id = binding.get("source_case_id")
    if binding.get("card_id", source_id) != source_id:
        raise InputError(f"{goal}: suite card id changed")
    if (not isinstance(card, dict) or card.get("id") != source_id
            or entry.get("source_case_id") != source_id
            or entry.get("card_id") != source_id
            or card.get("function") != binding.get("api")
            or card.get("formalized") is not True):
        raise InputError(f"{goal}: source-backed card does not match the binding")
    record = source_records.get(source_id)
    if (not isinstance(record, dict) or record.get("card_id") != source_id
            or record.get("collection") != "cards"
            or record.get("instance_id") != binding.get("instance_id")
            or record.get("template_ref") != binding.get("template")
            or record.get("legacy_semantic_sha256") != binding.get("case_semantic_sha256")
            or record.get("card_semantic_sha256") != card_semantic_sha256(card)
            or ("card_semantic_sha256" in binding
                and binding["card_semantic_sha256"] != record.get("card_semantic_sha256"))):
        raise InputError(f"{goal}: reviewed source/card provenance changed")
    clauses = card.get("postcondition")
    if (not isinstance(clauses, list)
            or any(not isinstance(clause, dict) or not isinstance(clause.get("id"), str)
                   or not isinstance(clause.get("kind"), str) for clause in clauses)):
        raise InputError(f"{goal}: card postcondition is malformed")
    by_id = {clause["id"]: clause for clause in clauses}
    if len(by_id) != len(clauses):
        raise InputError(f"{goal}: duplicate postcondition clause id")
    required = ({"return": "returns_success", "usage": "usage_intersection"}
                if goal == "copy-attributes" and source_id.endswith("-copy_attributes_and_usage")
                else {"terminal": "panics"} if goal == "copy-attributes"
                else SCOPED_POSTCONDITIONS[goal])
    supported = entry.get("supported_clause_ids")
    partial = entry.get("partial_clause_ids")
    unbound = entry.get("unbound_clause_ids")
    if (not isinstance(supported, list) or set(supported) != set(required)
            or not isinstance(partial, list) or not set(partial) <= set(supported)
            or not isinstance(unbound, list) or not set(unbound) <= set(by_id)):
        raise InputError(f"{goal}: scoped clause registry disagrees with checker")
    for clause_id, kind in required.items():
        if by_id.get(clause_id, {}).get("kind") != kind:
            raise InputError(f"{goal}: card clause {clause_id} changed")
    anchors = entry.get("anchor_card_ids", [])
    if anchors:
        expected_sources = [source_id, *anchors]
        hashes = binding.get("source_semantic_hashes")
        if (binding.get("source_case_ids") != expected_sources
                or not isinstance(hashes, dict) or set(hashes) != set(expected_sources)):
            raise InputError(f"{goal}: source anchor set changed")
        for anchor_id in expected_sources:
            anchor_record = source_records.get(anchor_id)
            if (not isinstance(anchor_record, dict)
                    or hashes[anchor_id] != anchor_record.get("legacy_semantic_sha256")):
                raise InputError(f"{goal}: source anchor {anchor_id} changed")


def assess_card(goal: str, binding: dict, entry: dict, card: dict | None,
                source_records: dict[str, dict], steps: list[dict],
                observations: list[dict], mask: int = 0x7F,
                capture_error: str | None = None) -> dict:
    """Evaluate a reviewed card projection against actual public observations."""
    validate_card_binding(goal, binding, entry, card, source_records)
    return REQUIREMENT_ORACLES[goal][1](
        binding, steps, observations, mask, capture_error=capture_error)
