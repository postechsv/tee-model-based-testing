#!/usr/bin/env python3
"""Rebuild the GP-only requirement cards from the preserved reviewed catalog.

This is a migration tool. Runtime generation and assessment must read the cards
and binding registry, not the schema-2 input or the archived source catalog.
No missing GP quotation, source part, or normative strength is guessed.
"""

from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parents[1]
NORMALIZED_SNAPSHOT = (
    HERE.parent / "results/requirement-card-20261129/source-before/driver/test-requirements.json"
)
SOURCE_ARCHIVE = (
    HERE.parent / "results/gp131-normalization-20261125/original-test-requirements.json"
)
PART_EVIDENCE = (
    HERE.parent / "results/requirement-card-20261129/pdf-part-review/candidates.json"
)
PART_APPROVALS = HERE / "catalog/source-part-approvals.json"
PDF_EVIDENCE_ROOT = (
    HERE.parent / "results/gp131-requirements-20261125/evidence"
)
API_PART_HEADINGS = {
    "Description", "Parameters", "Return Code", "Return Value",
    "Panic Reasons", "Backward Compatibility", "Result Size",
    "Result Sizes", "General Principles", "Application", "Generation",
}
SEMANTIC_KEYS = (
    "kind", "source", "precondition", "input_condition", "observe",
    "expect", "goal_template", "notes",
)
GP_USAGE_BITS = [
    "TEE_USAGE_EXTRACTABLE", "TEE_USAGE_ENCRYPT", "TEE_USAGE_DECRYPT",
    "TEE_USAGE_MAC", "TEE_USAGE_SIGN", "TEE_USAGE_VERIFY", "TEE_USAGE_DERIVE",
]
DIRECT_IDS = {
    *(f"GP131-TEE_RestrictObjectUsage1-usage_bit_old{o}_mask{m}"
      for o in (0, 1) for m in (0, 1)),
    "GP131-TEE_ResetTransientObject-reset_material_and_rights",
    "GP131-TEE_GetObjectInfo1-invalid_handle",
    "GP131-TEE_RestrictObjectUsage1-invalid_handle",
    "GP131-TEE_FreeTransientObject-null_noop",
    "GP131-TEE_ResetTransientObject-null_noop",
    "GP131-TEE_PopulateTransientObject-populate_copies_material",
    "GP131-TEE_PopulateTransientObject-not_uninitialized_transient",
    "GP131-TEE_CopyObjectAttributes1-copy_attributes_and_usage",
    "GP131-TEE_CopyObjectAttributes1-source_uninitialized",
    "GP131-TEE_CopyObjectAttributes1-destination_initialized",
    "GP131-TEE_FreeOperation-null_noop",
    "GP131-TEE_SetOperationKey2-same_object",
    "GP131-TEE_CopyOperation-incompatible_handles",
    "GP131-TEE_CloseObject-null_noop",
    "GP131-TEE_GenerateKey-random_material_initializes",
    "GP131-TEE_GetOperationInfo-describe",
    "GP131-TEE_CopyOperation-copy_state_and_keys",
    "GP131-TEE_DigestDoFinal-short_nonxof",
    "GP131-TEE_DigestDoFinal-final_hash",
    "GP131-TEE_ResetOperation-reset_preserves_keys",
    "GP131-TEE_GetObjectInfo1-transient_information",
    "GP131-TEE_AllocateTransientObject-allocate_initial_state",
    "GP131-TEE_GetOperationInfoMultiple-short_structure",
    "GP131-TEE_GetOperationInfoMultiple-describe_all_keys",
    "GP131-TEE_GenerateKey-not_uninitialized_transient",
    "GP131-TEE_GenerateKey-unsupported_or_excessive_keysize",
    "GP131-TEE_ResetOperation-invalid_or_key_unset",
    "GP131-TEE_SetOperationKey-clear_key",
    "GP131-TEE_DigestUpdate-accumulate",
}
def canonical_sha(value: object) -> str:
    data = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def semantic_record(case: dict) -> dict:
    return {key: case[key] for key in SEMANTIC_KEYS}


def clause(cid: str, kind: str, paraphrase: str | None = None,
           **extra: object) -> dict:
    out: dict = {"id": cid, "kind": kind}
    if paraphrase is not None:
        out["paraphrase"] = paraphrase
    out.update(extra)
    return out


def result_clause(case: dict) -> dict:
    result = case["expect"].get("result")
    if result == "TEE_SUCCESS":
        return clause("return", "returns_success", result)
    if result == "void":
        return clause("return", "returns_void", result)
    raise ValueError(f"unexpected direct-result contract: {case['id']} {result}")


def common_observation(case: dict, probe: str | None = None) -> list[dict]:
    out: list[dict] = []
    if probe is not None:
        out.append({"id": "before", "api": probe, "at": "before"})
        out.append({"id": "after", "api": probe, "at": "after"})
    out.append({
        "id": "raw_response",
        "kind": "return_or_terminal_event",
    })
    return out


def structure_direct(card: dict, case: dict) -> None:
    cid = case["id"]
    card["formalized"] = True
    card.pop("reason", None)
    # These are the catalog's explicit semantic fields. Original case prose is
    # retained in catalog_statement; unobserved clauses remain present here.
    card["precondition"] = []
    card["deviation"] = "none"
    if "RestrictObjectUsage1-usage_bit_old" in cid:
        match = re.search(r"old([01])_mask([01])$", cid)
        assert match
        old, requested = (int(x) for x in match.groups())
        card["precondition"].append({
            "usage_bit": ["x", "b"], "is": "set" if old else "cleared"
        })
        card["arguments"] = {
            "object": "x",
            "objectUsage": {"bit": "b", "is": "set" if requested else "cleared"},
        }
        card["postcondition"] = [
            result_clause(case),
            clause("usage", "usage_and_mask", case["expect"]["relations"][0]),
            clause(
                "non_usage_state", "state_unchanged",
                case["expect"]["relations"][1],
                fields=[
                    "objectType", "objectSize", "attributes",
                    "streamContents", "dataPosition",
                ],
            ),
        ]
        card["variants"] = {
            "b": GP_USAGE_BITS,
        }
        card["applicability"] = {
            "object_context": [
                "transient_uninitialized", "transient_initialized",
                "persistent_initialized",
            ],
        }
        card["observations"] = common_observation(
            case, "TEE_GetObjectInfo1"
        ) + [{
            "id": "non_usage_state",
            "kind": "object_state_or_followup_probe",
            "at": ["before", "after"],
        }]
        return

    if cid == "GP131-TEE_ResetTransientObject-reset_material_and_rights":
        card["precondition"].append({
            "object_state": ["initialized_restricted_transient",
                             "uninitialized_restricted_transient"]
        })
        card["arguments"] = {
            "object": "x"
        }
        rel = case["expect"]["relations"]
        card["postcondition"] = [
            result_clause(case),
            clause("uninitialized_material",
                   "object_uninitialized_and_key_material_removed", rel[0]),
            clause("usage", "all_usage_bits_set", rel[1]),
            clause("container",
                   "container_type_max_size_preserved_object_size_zero", rel[2]),
            clause("repopulate", "repopulatable_with_different_material", rel[3]),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(
            case, "TEE_GetObjectInfo1"
        ) + [{
            "id": "material_and_repopulate",
            "kind": "attribute_or_followup_api_probe",
            "at": "after",
        }]
        return

    if cid in {
        "GP131-TEE_GetObjectInfo1-invalid_handle",
        "GP131-TEE_RestrictObjectUsage1-invalid_handle",
    }:
        card["precondition"].append({"fixture": "separate_ta_instance"})
        card["arguments"] = {
            "object": {"invalid_opened_handle": True},
        }
        card["postcondition"] = [
            clause("terminal", "panics", case["expect"]["relations"][0])
        ]
        card["variants"] = {}
        card["applicability"] = {
            "handle_kind": ["TEE_HANDLE_NULL", "stale_closed", "foreign"]
        }
        card["observations"] = [{
            "id": "terminal", "kind": "ta_terminal_event",
            }]
        card["deviation"] = "handle"
        return

    if cid in {
        "GP131-TEE_FreeTransientObject-null_noop",
        "GP131-TEE_ResetTransientObject-null_noop",
    }:
        card["arguments"] = {
            "object": None, "paraphrase": case["input_condition"]
        }
        card["postcondition"] = [
            result_clause(case),
            clause("state", "state_unchanged", case["expect"]["relations"][0]),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(
            case, "TEE_GetObjectInfo1"
        )
        return

    if cid == "GP131-TEE_PopulateTransientObject-not_uninitialized_transient":
        card["precondition"].append({"fixture": "separate_ta_instance"})
        card["arguments"] = {
            "object": {"not_valid_uninitialized_transient": True},
            "attrs": "valid_for_object_type",
        }
        card["postcondition"] = [
            clause("terminal", "panics", case["expect"]["relations"][0])
        ]
        card["variants"] = {}
        card["applicability"] = {
            "object_state": [
                "invalid", "persistent", "initialized_transient"
            ]
        }
        card["observations"] = [{
            "id": "terminal", "kind": "ta_terminal_event",
            }]
        card["deviation"] = "state"
        return

    if cid == "GP131-TEE_PopulateTransientObject-populate_copies_material":
        card["precondition"].append({
            "object_state": "valid_uninitialized_transient"
        })
        card["arguments"] = {
            "object": "x",
            "attrs": "complete_correctly_sized_consistent",
        }
        rel = case["expect"]["relations"]
        card["postcondition"] = [
            result_clause(case),
            clause("attributes", "initialized_with_supplied_attributes", rel[0]),
            clause("buffers", "independent_of_caller_attribute_buffers", rel[1]),
        ]
        card["variants"] = {}
        card["observation_contexts"] = {
            "caller_buffer_after_call": ["mutated", "released"]
        }
        card["observations"] = common_observation(
            case, "TEE_GetObjectInfo1"
        ) + [{
            "id": "attribute_snapshot",
            "kind": "attribute_retrieval_after_caller_buffer_change",
        }]
        return

    if cid == "GP131-TEE_CopyObjectAttributes1-copy_attributes_and_usage":
        card["precondition"] = [
            {"srcObject": "initialized"},
            {"destObject": "uninitialized_transient"},
            {"source_destination": "compatible_type_and_size"},
        ]
        card["arguments"] = {"destObject": "dest", "srcObject": "src"}
        card["postcondition"] = [
            clause("return", "returns_success", "TEE_SUCCESS"),
            clause("attributes", "attributes_copied", "Destination receives source attributes."),
            clause("usage", "usage_intersection", "Destination usage is prior destination usage AND source usage."),
        ]
        card["variants"] = {}
        card["observations"] = [
            {"id": "source_before", "api": "TEE_GetObjectInfo1", "at": "before"},
            {"id": "destination_before", "api": "TEE_GetObjectInfo1", "at": "before"},
            {"id": "raw_response", "kind": "return_or_terminal_event"},
            {"id": "destination_after", "api": "TEE_GetObjectInfo1", "at": "after"},
        ]
        return

    if cid in {"GP131-TEE_CopyObjectAttributes1-source_uninitialized",
               "GP131-TEE_CopyObjectAttributes1-destination_initialized"}:
        state = cid.removeprefix("GP131-TEE_CopyObjectAttributes1-")
        card["precondition"] = [{"fixture": "separate_ta_instance"}, {"object_state": state}]
        card["arguments"] = {"destObject": "dest", "srcObject": "src"}
        card["postcondition"] = [clause("terminal", "panics", "The calling TA instance panics.")]
        card["variants"] = {}
        card["observations"] = [{"id": "terminal", "kind": "ta_terminal_event"}]
        card["deviation"] = "state"
        return

    if cid == "GP131-TEE_FreeOperation-null_noop":
        card["arguments"] = {"operation": None, "paraphrase": "Pass TEE_HANDLE_NULL."}
        card["postcondition"] = [
            clause("return", "returns_void", "The void call returns without terminating the TA."),
            clause("state", "state_unchanged", "The call does nothing."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case, "TEE_GetOperationInfo")
        return

    if cid == "GP131-TEE_SetOperationKey2-same_object":
        card["precondition"] = [
            {"operation": "initial_two_key_AES_XTS"},
            {"key1": "initialized_AES"}, {"key2": "same_object_as_key1"},
        ]
        card["arguments"] = {"operation": "op", "key1": "key", "key2": "key"}
        card["postcondition"] = [clause("return", "returns_error_security", "TEE_ERROR_SECURITY")]
        card["variants"] = {}
        card["observations"] = common_observation(case)
        card["deviation"] = "unclassified"
        return

    if cid == "GP131-TEE_CopyOperation-incompatible_handles":
        card["precondition"] = [
            {"dstOperation": "live"}, {"srcOperation": "live"},
            {"compatibility": "algorithm_or_mode_mismatch_or_source_key_oversize"},
        ]
        card["arguments"] = {"dstOperation": "dst", "srcOperation": "src"}
        card["postcondition"] = [clause("terminal", "panics", "The calling TA instance panics.")]
        card["variants"] = {}
        card["applicability"] = {"incompatibility": [
            "algorithm_or_mode_mismatch", "source_key_exceeds_destination_max"]}
        card["observations"] = [{"id": "terminal", "kind": "ta_terminal_event"}]
        card["deviation"] = "state"
        return

    if cid == "GP131-TEE_CloseObject-null_noop":
        card["arguments"] = {"object": None}
        card["postcondition"] = [
            clause("return", "returns_void", "The void call returns normally."),
            clause("state", "state_unchanged", "Closing NULL has no effect."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case, "TEE_GetObjectInfo1")
        return

    if cid == "GP131-TEE_GenerateKey-random_material_initializes":
        card["precondition"] = [{"object_state": "uninitialized_AES_128_transient"}]
        card["arguments"] = {"object": "x", "keySize": 128, "params": []}
        card["postcondition"] = [
            clause("return", "returns_success", "Valid AES-128 generation succeeds."),
            clause("material", "generated_key_initializes_object",
                   "The object receives randomly generated secret material."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case, "TEE_GetObjectInfo1")
        return

    if cid == "GP131-TEE_GetOperationInfo-describe":
        card["precondition"] = [{"operation_state": "freshly_allocated"}]
        card["arguments"] = {"operation": "x"}
        card["postcondition"] = [
            clause("allocation_fields", "allocation_fields_reflected", "Algorithm, mode and maximum key size match allocation."),
            clause("operation_class", "operation_class_reported", "The class identifies the algorithm kind."),
            clause("key_size", "operation_key_size_reported",
                   "A multiple-key operation reports zero keySize; GP §6.2.3 does not define the unset single-key value."),
            clause("required_usage", "required_key_usage_reported", "The required usage follows the algorithm and mode."),
            clause("handle_state", "operation_handle_flags_reported", "Defined initial flags are reported."),
            clause("digest_length", "digest_length_by_class", "Digest length follows its class; undefined for the selected AES ciphers."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case)
        return

    if cid == "GP131-TEE_CopyOperation-copy_state_and_keys":
        card["precondition"] = [{"source_destination": "compatible_open_operations"}]
        card["arguments"] = {"dstOperation": "dst", "srcOperation": "src"}
        card["postcondition"] = [
            clause("compatible_return", "returns_void", "Compatible copy returns normally."),
            clause("public_state_projection", "operation_state_copied", "Public source operation state is copied to destination."),
            clause("key_material_equality", "key_material_copied", "Actual secret key material is copied."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case, "TEE_GetOperationInfo")
        return

    if cid == "GP131-TEE_DigestDoFinal-short_nonxof":
        card["precondition"] = [{"operation": "SHA_256_non_XOF_digest"}, {"hash_capacity": "less_than_32_bytes"}]
        card["arguments"] = {"operation": "x", "hashLen": "insufficient"}
        card["postcondition"] = [
            clause("return", "returns_error_short_buffer", "A short buffer returns TEE_ERROR_SHORT_BUFFER."),
            clause("state", "digest_not_finalized", "The operation remains available for finalization."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case)
        return

    if cid == "GP131-TEE_DigestDoFinal-final_hash":
        card["precondition"] = [{"operation": "SHA_256_non_XOF_digest"}]
        card["arguments"] = {"operation": "x", "hashLen": "sufficient"}
        card["postcondition"] = [
            clause("return", "returns_success", "A sufficient output buffer succeeds."),
            clause("hash", "digest_hash_matches_input", "The hash equals SHA-256 over all supplied bytes."),
            clause("reset", "digest_reset_after_final", "The digest operation returns to its initial state."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case)
        return

    if cid == "GP131-TEE_ResetOperation-reset_preserves_keys":
        card["precondition"] = [{"operation": "keyed_multi_stage"}]
        card["arguments"] = {"operation": "x"}
        card["postcondition"] = [
            clause("return", "returns_void", "The reset call returns normally."),
            clause("initial_state", "operation_reset_to_initial", "The operation returns to its post-allocation state."),
            clause("key", "operation_key_preserved", "Configured key material is retained."),
        ]
        card["variants"] = {}
        card["observations"] = common_observation(case, "TEE_GetOperationInfo")
        return

    if cid == "GP131-TEE_GetObjectInfo1-transient_information":
        card["precondition"] = [{"object_state": "uninitialized_AES_transient"}]
        card["arguments"] = {"object": "x"}
        card["postcondition"] = [
            clause("return", "returns_success", "The valid object information call succeeds."),
            clause("type", "object_type_reported", "objectType matches the created object's type."),
            clause("max_size", "max_object_size_reported", "maxObjectSize matches the transient allocation parameter."),
            clause("object_size", "object_size_reported", "An uninitialized object has size zero."),
            clause("usage", "object_usage_reported", "The current usage bit vector is reported."),
            clause("data_size", "transient_data_size_zero", "A transient object's dataSize is zero."),
            clause("data_position", "transient_data_position_zero", "A transient object's dataPosition is zero."),
            clause("handle_flags", "object_handle_flags_reported", "The documented handle flags are reported."),
        ]
        card["variants"] = {"aes_bits": ["128", "192", "256"]}
        card["observations"] = common_observation(case)
        return

    if cid == "GP131-TEE_AllocateTransientObject-allocate_initial_state":
        card["precondition"] = [{"object_type": "AES"},
                                {"max_object_size": [128, 192, 256]}]
        card["arguments"] = {"objectType": "TEE_TYPE_AES",
                             "maxObjectSize": "aes_bits"}
        card["postcondition"] = [
            clause("return", "returns_success", "A valid AES container is allocated."),
            clause("uninitialized", "transient_initially_uninitialized", "The allocated container starts uninitialized."),
            clause("usage", "initial_usage_all_bits_set", "The initial key usage is 0xFFFFFFFF."),
            clause("handle", "allocated_handle_valid", "The returned object handle remains valid until deallocated."),
        ]
        card["variants"] = {"aes_bits": ["128", "192", "256"]}
        card["observations"] = common_observation(case, "TEE_GetObjectInfo1")
        return

    if cid == "GP131-TEE_GetOperationInfoMultiple-short_structure":
        card["precondition"] = [{"operation": "valid_AES_CBC_or_XTS"},
                                {"operationInfo_capacity": 0}]
        card["arguments"] = {"operation": "x", "operationSize": 0}
        card["postcondition"] = [
            clause("return", "returns_error_short_buffer",
                   "An insufficient output buffer returns TEE_ERROR_SHORT_BUFFER."),
        ]
        card["variants"] = {"key_count": ["one", "two"]}
        card["observations"] = [
            {"id": "raw_response", "kind": "return_or_terminal_event"},
            {"id": "required_length", "kind": "output_length"},
        ]
        return

    if cid == "GP131-TEE_GetOperationInfoMultiple-describe_all_keys":
        card["precondition"] = [{"operation": "fresh_AES_CBC_or_XTS"},
                                {"operationInfo_capacity": "exact_required_size"}]
        card["arguments"] = {"operation": "x", "operationSize": "40_or_48_bytes"}
        card["postcondition"] = [
            clause("return", "returns_success", "The full information call succeeds."),
            clause("allocation_fields", "allocation_fields_reflected", "Algorithm, mode and maximum key size match allocation."),
            clause("operation_class", "operation_class_reported", "The operation class matches the cipher algorithm."),
            clause("digest_length", "digest_length_by_class", "Cipher digestLength is zero for this API."),
            clause("handle_state", "operation_handle_flags_reported", "The defined initial flags are reported."),
            clause("operation_state", "operation_state_reported", "The initial operation state is reported."),
            clause("key_count", "operation_key_count_reported", "One or two required keys are reported."),
            clause("key_info", "operation_key_information_reported", "Unset key size and required usage are reported for each key."),
            clause("size", "operation_info_size_reported", "The returned byte length equals the required structure size."),
        ]
        card["variants"] = {"algorithm": ["AES_CBC", "AES_XTS"]}
        card["observations"] = common_observation(case)
        return

    if cid == "GP131-TEE_GenerateKey-not_uninitialized_transient":
        card["precondition"] = [{"fixture": "separate_ta_instance"},
                                {"object_state": "initialized_transient"}]
        card["deviation"] = "state"
        card["arguments"] = {"object": "already_initialized", "keySize": 128,
                             "params": []}
        card["postcondition"] = [clause("terminal", "panics",
                                        "The calling TA instance panics.")]
        card["variants"] = {}
        card["applicability"] = {"object_state": ["invalid", "persistent",
                                                   "initialized_transient"]}
        card["observations"] = [{"id": "terminal", "kind": "ta_terminal_event"}]
        return

    if cid == "GP131-TEE_GenerateKey-unsupported_or_excessive_keysize":
        card["precondition"] = [{"fixture": "separate_ta_instance"},
                                {"object_state": "uninitialized_AES_128_transient"}]
        card["deviation"] = "value"
        card["arguments"] = {"object": "x", "keySize": 256, "params": []}
        card["postcondition"] = [clause("terminal", "panics",
                                        "The calling TA instance panics.")]
        card["variants"] = {"reason": ["unsupported_key_size",
                                           "exceeds_allocated_maximum",
                                           "variable_size_requires_zero"]}
        card["observations"] = [{"id": "terminal", "kind": "ta_terminal_event"}]
        return

    if cid == "GP131-TEE_ResetOperation-invalid_or_key_unset":
        card["precondition"] = [{"fixture": "separate_ta_instance"}]
        card["deviation"] = "state"
        card["arguments"] = {"operation": {"invalid_or_key_unset": True}}
        card["postcondition"] = [clause("terminal", "panics",
                                        "The calling TA instance panics.")]
        card["variants"] = {"reason": ["invalid_handle", "key_not_set"]}
        card["observations"] = [{"id": "terminal", "kind": "ta_terminal_event"}]
        return

    if cid == "GP131-TEE_SetOperationKey-clear_key":
        card["precondition"] = [{"operation": "live_initial_single_key"}]
        card["arguments"] = {"operation": "x", "key": None}
        card["postcondition"] = [
            result_clause(case),
            clause("key", "operation_key_cleared", case["expect"]["relations"][0]),
            clause("material", "prior_copied_key_material_destroyed",
                   case["expect"]["relations"][0]),
            clause("state", "operation_initial_after_clear",
                   case["expect"]["relations"][0]),
        ]
        card["variants"] = {"prior_key": ["present", "absent"]}
        card["observations"] = common_observation(case, "TEE_GetOperationInfoMultiple") + [
            {"id": "private_material", "kind": "instrumented_memory_probe",
             "at": "after"},
        ]
        return

    if cid == "GP131-TEE_DigestUpdate-accumulate":
        card["precondition"] = [{"operation": "live_digest_initial_or_active"},
                                {"input_length": "within_algorithm_maximum"}]
        card["arguments"] = {"operation": "x", "chunk": "bounded_message_partition"}
        card["postcondition"] = [
            result_clause(case),
            clause("accumulation", "message_prefix_accumulates_in_call_order",
                   case["expect"]["relations"][0]),
            clause("active_state", "operation_becomes_active",
                   case["expect"]["relations"][0]),
            clause("partition", "chunk_partition_invariant_digest",
                   case["expect"]["relations"][1]),
        ]
        card["variants"] = {"chunk": ["empty", "non_block_aligned", "split"]}
        card["observations"] = common_observation(case) + [
            {"id": "active_info", "api": "TEE_GetOperationInfoMultiple",
             "at": "after"},
            {"id": "digest_probe", "api": "TEE_DigestDoFinal",
             "at": "after"},
        ]
        return

    raise AssertionError(f"missing direct-card decomposition: {cid}")


def build(normalized: dict, archive: dict, normalized_path: Path,
          archive_path: Path) -> tuple[dict, dict]:
    if normalized.get("schema_version") != 2 or archive.get("schema_version") != 1:
        raise ValueError("expected reviewed schema-2 catalog and schema-1 archive")
    cases = [c for instance in normalized["obligation_instances"]
             for c in instance["cases"]]
    excluded_cases = [c for group in normalized["supporting_records"]
                      for c in group["cases"]]
    source_cases = archive["requirements"]
    old_by_id = {c["id"]: c for c in source_cases}
    norm_by_id = {c["id"]: c for c in cases + excluded_cases}
    if (len(cases), len(excluded_cases), len(source_cases),
            len(old_by_id), len(norm_by_id)) != (927, 26, 953, 953, 953):
        raise ValueError("953-record normalization count or uniqueness changed")
    if set(old_by_id) != set(norm_by_id):
        raise ValueError("source IDs changed during normalization")
    for cid, current in norm_by_id.items():
        old = old_by_id[cid]
        if semantic_record(current) != semantic_record(old):
            raise ValueError(f"source case semantic record changed: {cid}")
    cards: list[dict] = []
    for case in cases:
        card = {
            "id": case["id"],
            "function": case["api"],
            "source": deepcopy(case["source"]),
            "formalized": False,
            "reason": "not_yet",
        }
        if case["id"] in DIRECT_IDS:
            structure_direct(card, case)
        cards.append(card)
    excluded: list[dict] = []
    for case in excluded_cases:
        excluded.append({
            "id": case["id"],
            "function": case["api"],
            "source": deepcopy(case["source"]),
            "reason": case["record_role"],
        })
    all_new = {c["id"]: c for c in cards + excluded}
    if len(all_new) != 953:
        raise ValueError("new card IDs are not one-to-one with source records")
    source_map = {m["source_id"]: m for m in normalized["source_record_mapping"]}
    if len(source_map) != 953 or set(source_map) != set(all_new):
        raise ValueError("source_record_mapping does not cover all 953 IDs")
    records: list[dict] = []
    for m in normalized["source_record_mapping"]:
        cid = m["source_id"]
        records.append({
            "source_id": cid,
            "card_id": cid if m["collection"] == "obligation_instances" else None,
            "collection": (
                "cards" if m["collection"] == "obligation_instances" else "excluded"
            ),
            "instance_id": m["instance_id"],
            "template_ref": m["template_ref"],
            "classification_reason": m.get("classification_reason", ""),
            "legacy_semantic_record": semantic_record(old_by_id[cid]),
            "legacy_semantic_sha256": canonical_sha(
                semantic_record(old_by_id[cid])
            ),
            "card_semantic_sha256": canonical_sha(all_new[cid]),
        })
    functions = [{
        "function": api["api"],
        "source": deepcopy(api["source"]),
        "kind": api["kind"],
        "deprecated": api["deprecated"],
    } for api in normalized["apis"]]
    if len(functions) != 155 or len({f["function"] for f in functions}) != 155:
        raise ValueError("function index must have 155 distinct entries")
    card_catalog = {
        "schema_version": 1,
        "gp_version": normalized["gp_version"],
        "catalog_kind": "GP requirement cards; model binding is separate",
        "source": deepcopy(normalized["source"]),
        "provenance_status": {
            "part_distribution_verified": False,
            "normative_strength_verified": False,
            "verbatim_source_text_verified": False,
            "note": (
                "Existing case descriptions are reviewed catalog paraphrases, "
                "not verbatim GP PDF quotations. Missing source part/strength/text "
                "must be reviewed; no value is inferred from a template name."
            ),
        },
        "summary": {
            "function_index": 155,
            "obligation_cards": 927,
            "excluded_supporting_records": 26,
            "directly_structured_cards": len(DIRECT_IDS),
            "unstructured_cards": 927 - len(DIRECT_IDS),
            "part_counts_pending": True,
        },
        "functions": functions,
        "cards": cards,
        "excluded": excluded,
    }
    mapping = {
        "schema_version": 1,
        "source_catalog_archive": {
            "path": os.path.relpath(archive_path.resolve(), HERE),
            "sha256": file_sha(archive_path),
            "records": 953,
        },
        "normalized_catalog_snapshot": {
            "path": os.path.relpath(normalized_path.resolve(), HERE),
            "sha256": file_sha(normalized_path),
            "records": 953,
        },
        "counting_rule": (
            "One obligation card per old implementation_obligation or "
            "compile_time_obligation case; supporting source records are excluded."
        ),
        "records": records,
    }
    return card_catalog, mapping




def normalized_space(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def page_at_extract_line(lines: list[str], line_number: int) -> int | None:
    page = None
    for line in lines[:line_number]:
        match = re.fullmatch(r"\[PDF page (\d+)\]", line.strip())
        if match:
            page = int(match.group(1))
    return page


def verified_quote(evidence: dict, evidence_root: Path,
                   heading: str, function: str) -> str:
    """Return a short GP verbatim span only after matching the PDF extract."""
    relative = Path(evidence["source_file"])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("PDF evidence file must stay under evidence root")
    source_file = evidence_root / relative
    excerpt = normalized_space(evidence["excerpt"])
    if not excerpt:
        raise ValueError(f"empty PDF quote: {relative}")
    raw = source_file.read_text()
    pattern = r"\s+".join(re.escape(word) for word in excerpt.split())
    if relative.parts[0] == "api-sections":
        if relative.name != f"{function}.txt":
            raise ValueError(f"wrong API extract for {function}: {relative}")
        lines = raw.splitlines()
        heading_line = evidence["heading_line"]
        clause_line = evidence["clause_line"]
        if (not 1 <= heading_line < clause_line <= len(lines)
                or lines[heading_line - 1].strip() != heading):
            raise ValueError(f"wrong PDF heading/clause line: {relative}")
        next_heading = next((i for i in range(heading_line + 1, len(lines) + 1)
                             if lines[i - 1] in API_PART_HEADINGS),
                            len(lines) + 1)
        if clause_line >= next_heading:
            raise ValueError(f"quote is outside {heading}: {relative}")
        segment = "\n".join(lines[heading_line - 1:next_heading - 1])
        matches = list(re.finditer(pattern, segment))
        matched_lines = [
            heading_line + segment[:match.start()].count("\n")
            for match in matches
        ]
        if matched_lines.count(clause_line) != 1:
            raise ValueError(f"PDF clause_line points elsewhere: {relative}")
        if (page_at_extract_line(lines, heading_line) != evidence.get(
                "heading_page", evidence["page"])
                or page_at_extract_line(lines, clause_line) != evidence["page"]):
            raise ValueError(f"PDF heading/clause page differs: {relative}")
    elif relative.as_posix() == "gp131.txt":
        # grep/file line pointers count newlines; splitlines() would also
        # split PDF form-feed page markers and shift all later line numbers.
        lines = raw.split("\n")
        heading_line = evidence["heading_file_line"]
        clause_line = evidence["clause_file_line_start"]
        if lines[heading_line - 1].strip() != f"{evidence['section']}      {heading}":
            raise ValueError(f"wrong global heading line: {relative}")
        matches = list(re.finditer(pattern, raw))
        if len(matches) != 1 or raw[:matches[0].start()].count("\n") + 1 != clause_line:
            raise ValueError(f"wrong global GP quote span: {relative}")
        heading_offset = sum(len(line) + 1 for line in lines[:heading_line - 1])
        if (raw[:heading_offset].count("\f") + 1 != evidence.get(
                "heading_page", evidence["page"])
                or raw[:matches[0].start()].count("\f") + 1 != evidence["page"]):
            raise ValueError(f"wrong global GP quote page: {relative}")
    else:
        raise ValueError(f"unsupported PDF evidence source: {relative}")
    return re.sub(r"^(?:•|o)\s+", "", excerpt)


def apply_part_approvals(card_catalog: dict, approvals: dict,
                         evidence_root: Path) -> None:
    """Apply only per-case PDF decisions recorded outside migration code."""
    if approvals.get("schema_version") != 1:
        raise ValueError("unsupported source-part approvals schema")
    if approvals.get("source_pdf_sha256") != card_catalog["source"]["pdf_sha256"]:
        raise ValueError("source-part approvals refer to a different GP PDF")
    cards = {c["id"]: c for c in card_catalog["cards"]}
    seen: set[str] = set()
    for approval in approvals["approvals"]:
        cid = approval["id"]
        if cid in seen or cid not in cards:
            raise ValueError(f"duplicate or unknown source-part approval: {cid}")
        seen.add(cid)
        evidence = approval["evidence"]
        card_source = cards[cid]["source"]
        if (evidence["page"] not in card_source["pages"]
                or evidence["section"] not in card_source["section"]
                or approval["status"] not in {
                    "approved_initial", "approved_shared_clause",
                    "approved_pdf_structure", "approved_crosscheck",
                    "approved_clause_review", "source_excerpt_only",
                    "reviewed_multi_section",
                }):
            raise ValueError(f"source-part approval lacks matching provenance: {cid}")
        primary_heading = approval.get("part", approval.get("heading"))
        primary_quote = verified_quote(
            evidence, evidence_root, primary_heading, cards[cid]["function"]
        )
        if approval["status"] != "reviewed_multi_section":
            card_source["text"] = primary_quote
            normative_words = set(re.findall(
                r"\b(?:SHALL|SHOULD)\b", card_source["text"]
            ))
            if len(normative_words) == 1:
                card_source["strength"] = normative_words.pop()
        for extra in approval.get("additional_evidence", []):
            outside_original = (extra["page"] not in card_source["pages"]
                                and extra["section"] not in card_source["section"])
            if outside_original and not (approval["status"] ==
                                        "reviewed_multi_section" and
                                        extra.get("cross_section") is True):
                raise ValueError(f"additional PDF evidence outside source: {cid}")
            verified_quote(
                extra, evidence_root,
                extra.get("heading", primary_heading), cards[cid]["function"]
            )
        if approval["status"] == "source_excerpt_only":
            if "part" in approval:
                raise ValueError(f"excerpt-only approval cannot resolve part: {cid}")
        elif approval["status"] == "reviewed_multi_section":
            if "part" in approval:
                raise ValueError(f"multi-section evidence cannot resolve part: {cid}")
        else:
            card_source["part"] = approval["part"]

def apply_part_evidence(card_catalog: dict, mapping: dict, audit: dict,
                        approvals: dict | None = None) -> None:
    """Attach verified section headings; candidate subheadings stay audit-only."""
    rows = {r["id"]: r for r in audit["rows"]}
    cards = {c["id"]: c for c in card_catalog["cards"]}
    approved = {a["id"]: a for a in (approvals or {}).get("approvals", [])}
    if len(rows) != 927 or set(rows) != set(cards):
        raise ValueError("PDF heading audit does not cover 927 cards exactly")
    for cid, card in cards.items():
        row = rows[cid]
        refs = []
        for hit in row["section_heading_evidence"]:
            refs.append({
                "section": hit["section"], "page": hit["page"],
                "heading": hit["heading"],
                "pdf_text_line": hit["pdf_text_line"],
            })
        part = card["source"].get("part")
        if part and not any(hit["heading"] == part for hit in refs):
            match = next((hit for hit in row["api_subheading_candidates"]
                          if hit["heading"] == part), None)
            if match is None:
                # A manually reviewed part can rank below the audit's top
                # three lexical candidates. Its exact approval ref is added
                # below and checked by verify_current.
                if cid not in approved:
                    raise ValueError(f"verified part lacks PDF heading: {cid}")
            else:
                refs.append({
                    "section": card["source"]["section"],
                    "page": match["heading_page"],
                    "heading": part,
                    "api_extract_line": match["heading_line"],
                })
        if cid in approved:
            approval = approved[cid]
            part_or_heading = approval.get("part", approval.get("heading"))
            for precise in [approval["evidence"]] + approval.get("additional_evidence", []):
                ref = {
                    "section": precise["section"],
                    "page": precise.get("heading_page", precise["page"]),
                    "heading": precise.get("heading", part_or_heading),
                }
                if precise["source_file"].startswith("api-sections/"):
                    ref["api_extract_line"] = precise["heading_line"]
                    ref["api_clause_line"] = precise["clause_line"]
                    ref["clause_page"] = precise["page"]
                else:
                    ref["pdf_file_heading_line"] = precise["heading_file_line"]
                    if "clause_file_line_start" in precise:
                        ref["pdf_file_clause_line"] = precise["clause_file_line_start"]
                if precise.get("cross_section") is True:
                    ref["approved_cross_section"] = True
                if ref not in refs:
                    refs.append(ref)
        card["source"]["evidence"] = refs
    card_catalog["summary"]["verified_part_counts"] = dict(Counter(
        c["source"]["part"] for c in cards.values()
        if "part" in c["source"]
    ))
    card_catalog["summary"]["unresolved_part_count"] = sum(
        "part" not in c["source"] for c in cards.values()
    )
    for rec in mapping["records"]:
        if rec["card_id"]:
            rec["card_semantic_sha256"] = canonical_sha(cards[rec["card_id"]])

def encode(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def verify(card_catalog: dict, mapping: dict, normalized: dict,
           archive: dict) -> None:
    cards = card_catalog["cards"]
    excluded = card_catalog["excluded"]
    records = mapping["records"]
    assert (len(cards), len(excluded), len(records)) == (927, 26, 953)
    assert len({x["id"] for x in cards + excluded}) == 953
    assert len({x["source_id"] for x in records}) == 953
    old = {c["id"]: c for c in archive["requirements"]}
    new = {c["id"]: c for c in cards + excluded}
    for rec in records:
        cid = rec["source_id"]
        obj = new[cid]
        if any(obj["source"].get(k) != v for k, v in old[cid]["source"].items()):
            raise ValueError(f"source provenance changed: {cid}")
        if rec["legacy_semantic_record"] != semantic_record(old[cid]):
            raise ValueError(f"legacy semantic record changed: {cid}")
        if rec["legacy_semantic_sha256"] != canonical_sha(
                rec["legacy_semantic_record"]):
            raise ValueError(f"legacy semantic digest changed: {cid}")
        if rec["card_semantic_sha256"] != canonical_sha(obj):
            raise ValueError(f"card semantic digest changed: {cid}")
        if rec["collection"] == "cards" and rec["card_id"] != cid:
            raise ValueError(f"card mapping changed: {cid}")
        if rec["collection"] == "excluded" and rec["card_id"] is not None:
            raise ValueError(f"excluded source was given a card: {cid}")
    verified_parts = Counter()
    for card in cards:
        src = card["source"]
        if "part" in src:
            verified_parts[src["part"]] += 1
            if "evidence" in src and not any(
                    hit["heading"] == src["part"]
                    for hit in src["evidence"]):
                raise ValueError(f"part lacks matching PDF heading evidence: {card['id']}")
    if "verified_part_counts" in card_catalog["summary"]:
        if dict(verified_parts) != card_catalog["summary"]["verified_part_counts"]:
            raise ValueError("verified source.part counts disagree with cards")
        if card_catalog["summary"]["unresolved_part_count"] != 927 - sum(verified_parts.values()):
            raise ValueError("unresolved source.part count disagrees with cards")
        if sum(bool(c["source"].get("evidence")) for c in cards) != 927:
            raise ValueError("PDF section-heading evidence does not cover all cards")
    if {x["id"] for x in cards if x["formalized"]} != DIRECT_IDS:
        raise ValueError("direct-card set differs from reviewed binding inventory")
    if len(normalized["apis"]) != len(card_catalog["functions"]):
        raise ValueError("function index changed")


def refresh_summary_and_hashes(card_catalog: dict, mapping: dict) -> None:
    cards = card_catalog["cards"]
    summary = card_catalog["summary"]
    summary["directly_structured_cards"] = sum(c["formalized"] for c in cards)
    summary["unstructured_cards"] = len(cards) - summary["directly_structured_cards"]
    summary["verified_part_counts"] = dict(Counter(
        c["source"]["part"] for c in cards if "part" in c["source"]
    ))
    summary["unresolved_part_count"] = sum(
        "part" not in c["source"] for c in cards
    )
    objects = {c["id"]: c for c in cards + card_catalog["excluded"]}
    for rec in mapping["records"]:
        rec["card_semantic_sha256"] = canonical_sha(objects[rec["source_id"]])


def validate_schema(card_catalog: dict, schema_path: Path) -> None:
    if not schema_path.exists():
        raise ValueError(f"missing card schema: {schema_path}")
    try:
        import jsonschema
    except ImportError as exc:
        raise ValueError("jsonschema Draft7 validator is required") from exc
    schema = json.loads(schema_path.read_text())
    errors = list(jsonschema.Draft7Validator(schema).iter_errors(card_catalog))
    if errors:
        first = errors[0]
        raise ValueError(f"card schema failed at {list(first.path)}: {first.message}")


def verify_current(card_catalog: dict, mapping: dict,
                   strict_hashes: bool = True,
                   strict_summary: bool = True) -> None:
    """Check the versioned card/map pair without any external old catalog."""
    cards = card_catalog["cards"]
    excluded = card_catalog["excluded"]
    records = mapping["records"]
    if (len(cards), len(excluded), len(records),
            len(card_catalog["functions"])) != (927, 26, 953, 155):
        raise ValueError("card, excluded, map, or function count changed")
    objects = {c["id"]: c for c in cards + excluded}
    by_source = {r["source_id"]: r for r in records}
    if len(objects) != 953 or len(by_source) != 953 or set(objects) != set(by_source):
        raise ValueError("953 source-to-card IDs are not one-to-one")
    functions = {f["function"] for f in card_catalog["functions"]}
    if len(functions) != 155:
        raise ValueError("function index is not unique")
    for cid, obj in objects.items():
        rec = by_source[cid]
        legacy = rec["legacy_semantic_record"]
        if obj["function"] not in functions or not cid.startswith(
                f"GP131-{obj['function']}-"):
            raise ValueError(f"card function/ID mismatch: {cid}")
        if any(obj["source"].get(k) != v
               for k, v in legacy["source"].items()):
            raise ValueError(f"source section/pages changed: {cid}")
        if rec["legacy_semantic_sha256"] != canonical_sha(legacy):
            raise ValueError(f"legacy semantic digest changed: {cid}")
        if strict_hashes and rec["card_semantic_sha256"] != canonical_sha(obj):
            raise ValueError(f"card semantic digest changed: {cid}")
        if ((cid in {c["id"] for c in cards}) != (rec["collection"] == "cards")
                or rec["card_id"] != (cid if rec["collection"] == "cards" else None)):
            raise ValueError(f"source collection mapping changed: {cid}")
        source = obj["source"]
        if source.get("strength") and source["strength"] not in source.get("text", ""):
            raise ValueError(f"normative strength is not in source.text: {cid}")
        if source.get("part") and not any(
                e["heading"] == source["part"]
                for e in source.get("evidence", [])):
            raise ValueError(f"source.part lacks heading evidence: {cid}")
        for hit in source.get("evidence", []):
            if (hit["page"] not in source["pages"]
                    and hit["section"] not in source["section"]
                    and not (hit.get("approved_cross_section") is True
                             and hit.get("pdf_file_heading_line")
                             and hit.get("pdf_file_clause_line"))):
                raise ValueError(f"evidence page/section outside cited source: {cid}")
    if strict_summary:
        expected = {
            "directly_structured_cards": sum(c["formalized"] for c in cards),
            "unstructured_cards": sum(not c["formalized"] for c in cards),
            "verified_part_counts": dict(Counter(
                c["source"]["part"] for c in cards if "part" in c["source"]
            )),
            "unresolved_part_count": sum(
                "part" not in c["source"] for c in cards
            ),
        }
        for key, value in expected.items():
            if card_catalog["summary"].get(key) != value:
                raise ValueError(f"card summary differs: {key}")


def audit_pdf_quotes(card_catalog: dict, evidence_root: Path) -> int:
    """Optional independent check of source.text against the GP PDF extract."""
    pdf = evidence_root / "source.pdf"
    if not pdf.exists() or file_sha(pdf) != card_catalog["source"]["pdf_sha256"]:
        raise ValueError("GP PDF missing or SHA-256 differs")
    full_text = (evidence_root / "gp131.txt").read_text().split("\f")
    checked = 0
    for card in card_catalog["cards"]:
        source = card["source"]
        quote = source.get("text")
        if not quote:
            continue
        pages = set(source["pages"]) | {
            e["page"] for e in source.get("evidence", [])
        }
        text_on_pages = " ".join(full_text[p - 1] for p in sorted(pages))
        if normalized_space(quote) not in normalized_space(text_on_pages):
            raise ValueError(f"source.text not found on cited GP pages: {card['id']}")
        checked += 1
    return checked


def audit_approved_pdf_provenance(card_catalog: dict, approvals: dict,
                                  evidence_root: Path) -> int:
    """Recheck each approval's exact heading, clause line, page and card text."""
    if approvals.get("source_pdf_sha256") != card_catalog["source"]["pdf_sha256"]:
        raise ValueError("PDF approval SHA-256 differs from catalog")
    cards = {card["id"]: card for card in card_catalog["cards"]}
    seen = set()
    for row in approvals["approvals"]:
        cid = row["id"]
        if cid in seen or cid not in cards:
            raise ValueError(f"duplicate or unknown PDF approval: {cid}")
        seen.add(cid)
        card = cards[cid]
        heading = row.get("part", row.get("heading"))
        quote = verified_quote(row["evidence"], evidence_root,
                               heading, card["function"])
        if (row["status"] != "reviewed_multi_section"
                and normalized_space(quote) != normalized_space(
                    card["source"].get("text", ""))):
            raise ValueError(f"approved PDF quote differs from card: {cid}")
        if row["status"] not in {"source_excerpt_only", "reviewed_multi_section"} and card["source"].get(
                "part") != row["part"]:
            raise ValueError(f"approved PDF part differs from card: {cid}")
        for precise in [row["evidence"]] + row.get("additional_evidence", []):
            subheading = precise.get("heading", heading)
            verified_quote(precise, evidence_root, subheading,
                           card["function"])
            refs = card["source"].get("evidence", [])
            if precise["source_file"].startswith("api-sections/"):
                present = any(
                    ref.get("heading") == subheading
                    and ref.get("page") == precise.get("heading_page", precise["page"])
                    and ref.get("api_extract_line") == precise["heading_line"]
                    and ref.get("api_clause_line") == precise["clause_line"]
                    and ref.get("clause_page") == precise["page"]
                    for ref in refs
                )
            else:
                present = any(
                    ref.get("heading") == subheading
                    and ref.get("page") == precise["page"]
                    and ref.get("pdf_file_heading_line") == precise["heading_file_line"]
                    and ref.get("pdf_file_clause_line") == precise["clause_file_line_start"]
                    and ref.get("approved_cross_section", False) ==
                        precise.get("cross_section", False)
                    for ref in refs
                )
            if not present:
                raise ValueError(f"approved PDF evidence ref missing from card: {cid}")
    return len(seen)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--normalized-catalog", type=Path,
                        default=NORMALIZED_SNAPSHOT)
    parser.add_argument("--source-archive", type=Path, default=SOURCE_ARCHIVE)
    parser.add_argument("--cards-out", type=Path,
                        default=HERE / "catalog/gp-requirements.json")
    parser.add_argument("--map-out", type=Path,
                        default=HERE / "catalog/source-card-map.json")
    parser.add_argument("--schema", type=Path,
                        default=HERE / "catalog/gp-requirements.schema.json")
    parser.add_argument("--part-evidence", type=Path, default=PART_EVIDENCE)
    parser.add_argument("--part-approvals", type=Path, default=PART_APPROVALS)
    parser.add_argument("--pdf-evidence-root", type=Path,
                        default=PDF_EVIDENCE_ROOT)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--import", dest="import_catalog", action="store_true",
                      help="reproduce the one-time migration from archived catalogs")
    mode.add_argument("--check", action="store_true",
                      help="validate the current versioned cards and map (default)")
    mode.add_argument("--sync-map", action="store_true",
                      help="refresh summary and card hashes after editing cards")
    parser.add_argument("--force", action="store_true",
                        help="allow --import to replace an existing catalog")
    parser.add_argument("--audit-pdf", action="store_true",
                        help="also match source.text against the official PDF extract")
    args = parser.parse_args()
    if args.force and not args.import_catalog:
        raise ValueError("--force applies only to --import")
    if args.import_catalog:
        normalized = json.loads(args.normalized_catalog.read_text())
        archive = json.loads(args.source_archive.read_text())
        cards, mapping = build(
            normalized, archive, args.normalized_catalog, args.source_archive
        )
        approvals = (json.loads(args.part_approvals.read_text())
                     if args.part_approvals.exists() else None)
        if approvals is not None:
            apply_part_approvals(cards, approvals, args.pdf_evidence_root)
        if args.part_evidence.exists():
            apply_part_evidence(
                cards, mapping, json.loads(args.part_evidence.read_text()),
                approvals,
            )
        refresh_summary_and_hashes(cards, mapping)
        verify(cards, mapping, normalized, archive)
        validate_schema(cards, args.schema)
        verify_current(cards, mapping)
        if not args.force and (args.cards_out.exists() or args.map_out.exists()):
            raise ValueError("--import would replace current cards; use --force")
        args.cards_out.write_text(encode(cards))
        args.map_out.write_text(encode(mapping))
    else:
        cards = json.loads(args.cards_out.read_text())
        mapping = json.loads(args.map_out.read_text())
        validate_schema(cards, args.schema)
        if args.sync_map:
            verify_current(cards, mapping, strict_hashes=False,
                           strict_summary=False)
            refresh_summary_and_hashes(cards, mapping)
            verify_current(cards, mapping)
            args.cards_out.write_text(encode(cards))
            args.map_out.write_text(encode(mapping))
        else:
            verify_current(cards, mapping)
    audited = audit_pdf_quotes(cards, args.pdf_evidence_root) if args.audit_pdf else 0
    if args.audit_pdf and args.part_approvals.exists():
        audit_approved_pdf_provenance(
            cards, json.loads(args.part_approvals.read_text()),
            args.pdf_evidence_root,
        )
    print(
        f"verified 953 source IDs -> {len(cards['cards'])} cards + "
        f"{len(cards['excluded'])} excluded, "
        f"{cards['summary']['directly_structured_cards']} structured, "
        f"{cards['summary'].get('unresolved_part_count', 927)} source parts unresolved"
        + (f", {audited} GP PDF quotes checked" if args.audit_pdf else "")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
