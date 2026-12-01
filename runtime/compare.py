#!/usr/bin/env python3
"""Check complete OP-TEE observation histories against the GP model.

A saved allowed-trace list is a cache, not necessarily the whole oracle. A cache
miss is a failure only when its completeness is established, or an independent
Maude membership query exhausts the model. Resource-bounded misses are unknown.
Exit codes: 0 = conformance pass, 1 = mismatch/input error, 2 = inconclusive.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import requirement_check

TARGET_DEAD = 0xFFFF3024
ORIGIN_TEE = 3
OUT_OF_MEMORY = 0xFFFF000C
SHORT_BUFFER = 0xFFFF0010
CRYPTO_OPS = {"op_alloc", "op_set_key", "op_set_key2", "op_info",
              "op_info_multiple", "op_copy", "op_free", "op_reset",
              "digest_update", "digest_final", "digest_extract"}
CRYPTO_GOALS = {"operation-key": "op_set_key", "operation-key2": "op_set_key2",
                "operation-copy": "op_copy"}
OPS = {"alloc", "info", "restrict", "reset", "free", "populate", "copy_attrs", "get_attr",
       "close_object", "generate_key"} | CRYPTO_OPS
VOID_OPS = {"reset", "free", "op_info", "op_copy", "op_free", "op_reset",
            "close_object", "digest_update"}
OPERATION_FLAG_MASK = 0x1E0000
OPERATION_KEY_SET = 0x00040000
AES_CBC_NOPAD = 0x10000110
OPERATION_COMMON_FIELDS = ("algorithm", "operationClass", "mode", "digestLength", "maxKeySize")
OPERATION_INFO_FIELDS = OPERATION_COMMON_FIELDS + ("keySize", "requiredKeyUsage", "handleState")
INFO_OUTPUT_LIMITS = {
    "objectType": 0xFFFFFFFF, "maxObjectSize": 0xFFFFFFFF,
    "objectSize": 0xFFFFFFFF, "objectUsage": 0xFFFFFFFF,
    "dataSize": 0xFFFFFFFFFFFFFFFF, "dataPosition": 0xFFFFFFFFFFFFFFFF,
}
InputError = requirement_check.InputError


def integer(value: Any, context: str, maximum: int | None = None) -> int:
    if type(value) is not int or value < 0 or (maximum is not None and value > maximum):
        raise InputError(f"{context}: expected a nonnegative integer")
    return value


def validate_info_outputs(outputs: Any, context: str) -> None:
    if not isinstance(outputs, dict):
        raise InputError(f"{context}: outputs must be an object")
    for field, maximum in INFO_OUTPUT_LIMITS.items():
        integer(outputs.get(field), f"{context}.{field}", maximum)


def normalize_operation_outputs(outputs: dict, multiple: bool, mask: int,
                                context: str) -> dict:
    """Compare defined GP operation metadata; never infer it from prior calls."""
    fields = OPERATION_COMMON_FIELDS + ("handleState",) if multiple else OPERATION_INFO_FIELDS
    # GetOperationInfo leaves cipher digestLength undefined, whereas
    # GetOperationInfoMultiple explicitly requires zero for cipher classes.
    if not multiple and outputs.get("operationClass") == 1:
        fields = tuple(field for field in fields if field != "digestLength")
    result = {field: integer(outputs.get(field), f"{context}.{field}", 0xFFFFFFFF)
              for field in fields}
    # These projections match the declared model vocabulary, including all
    # four defined operation flags; reserved bits remain outside this backend.
    result["handleState"] &= OPERATION_FLAG_MASK
    if not multiple:
        result["requiredKeyUsage"] &= mask
        # GP §6.2.3 does not define keySize for a single-key cipher whose
        # key has not been programmed. Keep the field for keyed CBC, XTS
        # (multi-key, defined zero), and keyless digest operations.
        if (result["algorithm"] == AES_CBC_NOPAD
                and not result["handleState"] & OPERATION_KEY_SET):
            result.pop("keySize")
        return result
    result["operationState"] = integer(outputs.get("operationState"), f"{context}.operationState", 0xFFFFFFFF)
    count = integer(outputs.get("numberOfKeys"), f"{context}.numberOfKeys", 2)
    keys = outputs.get("keyInformation")
    if not isinstance(keys, list) or len(keys) != count:
        raise InputError(f"{context}.keyInformation: key list must have numberOfKeys entries")
    result["numberOfKeys"] = count
    result["keyInformation"] = []
    for index, key in enumerate(keys):
        if not isinstance(key, dict):
            raise InputError(f"{context}.keyInformation[{index}]: expected an object")
        result["keyInformation"].append({
            "keySize": integer(key.get("keySize"), f"{context}.keyInformation[{index}].keySize", 0xFFFFFFFF),
            "requiredKeyUsage": integer(key.get("requiredKeyUsage"),
                f"{context}.keyInformation[{index}].requiredKeyUsage", 0xFFFFFFFF) & mask})
    return result


def validate_crypto_step(action: dict, context: str) -> None:
    def ref(field: str) -> None:
        value = action.get(field)
        if type(value) is not int or not -1 <= value < 16:
            raise InputError(f"{context}.{field}: handle slot must be -1 or 0..15")
    ref("slot")
    op = action["op"]
    if op == "op_alloc":
        if (action["slot"] < 0 or type(action.get("algorithm")) is not int
                or action["algorithm"] not in {0x10000110, 0x10000410, 0x50000004}
                or type(action.get("mode")) is not int
                or type(action.get("bits")) is not int
                or not ((action["algorithm"] == 0x50000004 and action["mode"] == 5
                         and action["bits"] == 0)
                        or (action["algorithm"] != 0x50000004 and action["mode"] in {0, 1}
                            and action["bits"] in {128, 192, 256}))):
            raise InputError(f"{context}: supported AES cipher or SHA-256 digest allocation required")
    elif op == "op_set_key":
        ref("key_slot")
    elif op == "op_set_key2":
        ref("key1_slot")
        ref("key2_slot")
    elif op == "op_copy":
        ref("src_slot")
    elif op == "op_info_multiple" and "operation_size" in action:
        integer(action["operation_size"], f"{context}.operation_size", 256)
    elif op in {"digest_update", "digest_final", "digest_extract"}:
        if op != "digest_extract":
            data = action.get("data_hex")
            if (not isinstance(data, str) or len(data) > 128 or len(data) % 2
                    or any(char not in "0123456789abcdef" for char in data)):
                raise InputError(f"{context}.data_hex: expected canonical 0..64 byte hex")
        if op in {"digest_final", "digest_extract"}:
            integer(action.get("hash_capacity"), f"{context}.hash_capacity", 64)
    if "result_slot" in action:
        if (op not in {"op_alloc", "op_set_key", "op_set_key2", "op_info_multiple", "digest_final", "digest_extract"}
                or type(action["result_slot"]) is not int or not 0 <= action["result_slot"] < 16):
            raise InputError(f"{context}: invalid result binding for operation API")


def normalize_observation(observation: dict, action: dict, mask: int,
                          context: str) -> dict:
    """Project the currently supported API outputs, without modelling state."""
    if not isinstance(observation, dict):
        raise InputError(f"{context}: observation must be an object")
    for key in ("op", "slot"):
        if (type(observation.get(key)) is not type(action[key])
                or observation.get(key) != action[key]):
            raise InputError(f"{context}: {key} disagrees with the input")
    outcome = observation.get("outcome")
    if outcome not in {"return", "panic"}:
        raise InputError(f"{context}: unsupported GP observation outcome")
    if "api_result" not in observation:
        raise InputError(f"{context}: missing api_result")
    result = observation["api_result"]
    if result is not None:
        integer(result, f"{context}.api_result", 0xFFFFFFFF)
    if outcome == "panic" and result is not None:
        raise InputError(f"{context}: panic cannot have an API result")
    if outcome == "return":
        if action["op"] in VOID_OPS and result is not None:
            raise InputError(f"{context}: void API cannot have a result")
        if action["op"] not in VOID_OPS and result is None:
            raise InputError(f"{context}: result-bearing API has no result")
    outputs = observation.get("outputs", {})
    if not isinstance(outputs, dict):
        raise InputError(f"{context}: outputs must be an object")
    defined = {}
    if action["op"] == "info" and outcome == "return" and result == 0:
        validate_info_outputs(outputs, f"{context}.outputs")
        defined = {key: outputs[key] for key in INFO_OUTPUT_LIMITS}
        defined["objectUsage"] &= mask
    elif action["op"] == "op_info" and outcome == "return":
        defined = normalize_operation_outputs(outputs, False, mask, f"{context}.outputs")
    elif (action["op"] == "op_info_multiple" and outcome == "return"
          and result in {0, SHORT_BUFFER}):
        defined = {"operationSize": integer(outputs.get("operationSize"),
                   f"{context}.outputs.operationSize", 0xFFFFFFFFFFFFFFFF)}
        if result == 0:
            defined.update(normalize_operation_outputs(outputs, True, mask,
                           f"{context}.outputs"))
    elif (action["op"] in {"digest_final", "digest_extract"} and outcome == "return"
          and result in {0, SHORT_BUFFER}):
        defined = {"hashLen": integer(outputs.get("hashLen"),
                   f"{context}.outputs.hashLen", 64)}
    elif action["op"] == "get_attr" and outcome == "return" and result == 0:
        material = outputs.get("attributeHex")
        if (not isinstance(material, str) or len(material) > 64 or len(material) % 2
                or any(char not in "0123456789abcdef" for char in material.lower())):
            raise InputError(f"{context}.outputs.attributeHex: invalid returned bytes")
        defined = {"attributeHex": material.lower()}
    return {"op": action["op"], "slot": action["slot"], "outcome": outcome,
            "api_result": result, "outputs": defined}


def validate_inputs(suite: dict, expected: dict) -> tuple[list, dict]:
    if not isinstance(suite, dict) or not isinstance(expected, dict):
        raise InputError("suite and expected must be JSON objects")
    if suite.get("gp_version") != "1.3.1":
        raise InputError("suite.gp_version must be 1.3.1")
    mask = integer(suite.get("known_usage_mask"), "suite.known_usage_mask", 0xFFFFFFFF)
    if mask != 0x7F:
        raise InputError("this GP 1.3.1 backend requires known_usage_mask=0x7f")
    cases = suite.get("cases")
    if not isinstance(cases, list) or not cases:
        raise InputError("suite.cases must be a nonempty array")
    ids = []
    for case in cases:
        if not isinstance(case, dict):
            raise InputError("each suite case must be an object")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id or case_id in ids:
            raise InputError("suite case IDs must be nonempty unique strings")
        ids.append(case_id)
        if case.get("kind") not in {"normal", "negative", "noop"}:
            raise InputError(f"{case_id}: unsupported case kind")
        if not isinstance(case.get("steps"), list) or not case["steps"]:
            raise InputError(f"{case_id}: steps must be nonempty")
        for index, action in enumerate(case["steps"]):
            if (not isinstance(action, dict) or action.get("op") not in OPS
                    or type(action.get("slot")) is not int):
                raise InputError(f"{case_id}[{index}]: invalid operation or slot")
            if action["op"] in CRYPTO_OPS:
                validate_crypto_step(action, f"{case_id}[{index}]")
            if action["op"] == "copy_attrs":
                if (not -1 <= action["slot"] < 16 or
                        type(action.get("src_slot")) is not int or
                        not -1 <= action["src_slot"] < 16):
                    raise InputError(f"{case_id}[{index}]: copy object slots must be -1 or 0..15")
                if "result_slot" in action and (type(action["result_slot"]) is not int or
                                                not 0 <= action["result_slot"] < 16):
                    raise InputError(f"{case_id}[{index}]: invalid copy result binding")
    provenance = expected.get("provenance", {})
    if "environment" in expected or "suite_sha256" in provenance:
        from model_adapter import normalize_environment, suite_fingerprint
        environment = normalize_environment(suite.get("environment"))
        if expected.get("environment", environment) != environment:
            raise InputError("expected environment disagrees with the suite")
        if ("suite_sha256" in provenance
                and provenance["suite_sha256"] != suite_fingerprint(suite)):
            raise InputError("expected traces belong to different suite inputs")
    predictions = expected.get("cases")
    if (not isinstance(predictions, list) or any(not isinstance(c, dict) for c in predictions)
            or [c.get("id") for c in predictions] != ids):
        raise InputError("expected case IDs/order must exactly match the suite")
    by_id = {}
    for case, prediction in zip(cases, predictions):
        legacy = "allowed_traces" not in prediction
        traces = [prediction.get("steps")] if legacy else prediction["allowed_traces"]
        if not isinstance(traces, list):
            raise InputError(f"{case['id']}: allowed_traces must be an array")
        complete = False if legacy else prediction.get("complete", False)
        if type(complete) is not bool:
            raise InputError(f"{case['id']}: complete must be a boolean")
        normalized = []
        for number, trace in enumerate(traces):
            if not isinstance(trace, list) or not trace or len(trace) > len(case["steps"]):
                raise InputError(f"{case['id']}: invalid allowed trace {number}")
            converted = []
            for index, observation in enumerate(trace):
                item = normalize_observation(observation, case["steps"][index], mask,
                                             f"{case['id']}.allowed[{number}][{index}]")
                if item["outcome"] == "panic" and index != len(trace) - 1:
                    raise InputError(f"{case['id']}: allowed trace continues after panic")
                converted.append(item)
            if len(trace) != len(case["steps"]) and converted[-1]["outcome"] != "panic":
                raise InputError(f"{case['id']}: allowed trace truncated without panic")
            if converted not in normalized:
                normalized.append(converted)
        if complete and not normalized:
            raise InputError(f"{case['id']}: empty allowed set is not a usable complete oracle")
        by_id[case["id"]] = {**prediction, "allowed_traces": normalized,
                               "complete": complete, "legacy_witness_only": legacy}
    return cases, by_id


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    for line_number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise InputError(f"actual line {line_number}: invalid JSON: {error.msg}") from error
        if not isinstance(row, dict):
            raise InputError(f"actual line {line_number}: expected a JSON object")
        rows.append(row)
    return rows


def first_divergence(traces: list[list[dict]], actual: list[dict], complete: bool) -> dict | None:
    """Allowed next outputs are conditional on the entire actual prefix."""
    for index, observed in enumerate(actual):
        compatible = [trace for trace in traces if len(trace) > index and trace[:index] == actual[:index]]
        allowed = []
        for trace in compatible:
            if trace[index] not in allowed:
                allowed.append(trace[index])
        if observed not in allowed:
            return {"step": index, "actual": observed,
                    "allowed_observations": allowed, "complete": complete,
                    "conditioned_on_actual_prefix": True}
    return None


def objective_status(goal: str | None, observations: list[dict], mask: int) -> str:
    if goal is None:
        return "not_requested"
    if goal == "all":
        return "achieved" if observations else "missed"
    if goal == "panic":
        return "achieved" if any(o["outcome"] == "panic" for o in observations) else "missed"
    if goal == "usage-zero":
        hit = bool(observations and not any(o["outcome"] == "panic" for o in observations)
                   and observations[-1]["op"] == "info"
                   and observations[-1]["outcome"] == "return"
                   and observations[-1]["api_result"] == 0
                   and observations[-1]["outputs"].get("objectUsage", mask) & mask == 0)
        return "achieved" if hit else "missed"
    # A hidden model-rule objective is not observable from CA/TA outputs.
    return "ambiguous"


def operation_objective_status(goal: str, steps: list[dict], observations: list[dict],
                               target_slot: int) -> str:
    """Observe exercise, not correctness; GP history membership is the oracle."""
    target_op = CRYPTO_GOALS[goal]
    objects: dict[int, bool] = {}
    operations: dict[int, bool] = {}
    for index, (action, observation) in enumerate(zip(steps, observations)):
        op, slot = action["op"], action["slot"]
        normal = observation["outcome"] == "return"
        success = normal and observation["api_result"] == 0
        void = normal and observation["api_result"] is None
        eligible = False
        if op == target_op and slot == target_slot and slot in operations:
            if op == "op_set_key":
                eligible = objects.get(action["key_slot"], False)
            elif op == "op_set_key2":
                eligible = objects.get(action["key1_slot"], False) and objects.get(action["key2_slot"], False)
            else:
                eligible = operations.get(action["src_slot"], False)
        if eligible:
            if not (void if op == "op_copy" else success):
                return "achieved"
            after = index + 1
            if (after < len(steps) and after < len(observations)
                    and steps[after]["op"] in {"op_info", "op_info_multiple"}
                    and steps[after]["slot"] == target_slot):
                return "achieved"
        if op == "alloc" and success:
            objects[slot] = False
        elif op == "populate" and success and slot in objects:
            objects[slot] = True
        elif op == "reset" and void and slot in objects:
            objects[slot] = False
        elif op == "free" and void:
            objects.pop(slot, None)
        elif op == "op_alloc" and success:
            operations[slot] = False
        elif op == "op_free" and void:
            operations.pop(slot, None)
        elif op == "op_set_key" and success and slot in operations:
            operations[slot] = objects.get(action["key_slot"], False)
        elif op == "op_set_key2" and success and slot in operations:
            operations[slot] = objects.get(action["key1_slot"], False) and objects.get(action["key2_slot"], False)
        elif op == "op_copy" and void and slot in operations:
            operations[slot] = operations.get(action["src_slot"], False)
        if observation["outcome"] == "panic":
            break
    return "missed"


# Reviewed GP postcondition checks live in the pure requirement_check module.
REQUIREMENT_ORACLES = requirement_check.REQUIREMENT_ORACLES


def _assess_requirement(goal: str, binding: dict, steps: list[dict],
                        observations: list[dict], mask: int,
                        card: dict | None, registry_entry: dict,
                        source_records: dict[str, dict],
                        capture_error: str | None = None) -> dict:
    return requirement_check.assess_card(
        goal, binding, registry_entry, card, source_records,
        steps, observations, mask, capture_error=capture_error)


def _load_card_assets() -> tuple[dict[str, dict], dict[str, dict], list[dict]]:
    """Load the specification cards and reviewed binding map, never the old catalog."""
    directory = Path(__file__).resolve().parents[1] / "catalog"
    catalog = json.loads((directory / "gp-requirements.json").read_text())
    mapping = json.loads((directory / "source-card-map.json").read_text())
    registry = json.loads((directory / "objective-bindings.json").read_text())
    if (catalog.get("schema_version") != 1 or catalog.get("gp_version") != "1.3.1"
            or mapping.get("schema_version") != 1
            or registry.get("schema_version") != 1
            or registry.get("gp_version") != "1.3.1"):
        raise InputError("requirement card/catalog/mapping schema mismatch")
    cards = {card["id"]: card for card in catalog["cards"]}
    records = {record["source_id"]: record for record in mapping["records"]}
    entries = registry["bindings"]
    if len(cards) != len(catalog["cards"]) or len(records) != len(mapping["records"]):
        raise InputError("duplicate card or source mapping id")
    return cards, records, entries


def _card_context(goal: str, binding: dict, cards: dict[str, dict],
                  records: dict[str, dict], entries: list[dict]) -> tuple[dict | None, dict]:
    source_id = binding["source_case_id"]
    key = "derived_id" if goal in {"object-independence", "copy-material-derived"} else "card_id"
    matches = [entry for entry in entries
               if entry.get("goal_family") == goal and entry.get(key) == source_id]
    if len(matches) != 1:
        raise InputError(f"{goal}: expected one reviewed objective-binding entry")
    card = None if key == "derived_id" else cards.get(source_id)
    entry = matches[0]
    requirement_check.validate_card_binding(goal, binding, entry, card, records)
    if "card_semantic_sha256" in binding and card is not None:
        if binding["card_semantic_sha256"] != requirement_check.card_semantic_sha256(card):
            raise InputError(f"{goal}: suite card fingerprint changed")
    return card, entry

def diagnostic_issues(divergence: dict | None) -> list[dict]:
    if not divergence:
        return []
    observed = divergence.get("actual", {})
    alternatives = divergence.get("allowed_observations", [])
    step = divergence["step"]
    issues = [{"step": step, "field": "trace_membership",
               "message": "No model history consistent with this complete actual prefix",
               "allowed_observations": alternatives, "actual": observed}]
    if len(alternatives) == 1:
        wanted = alternatives[0]
        for key in ("outcome", "api_result"):
            if wanted.get(key) != observed.get(key):
                issues.append({"step": step, "field": key,
                               "expected": wanted.get(key), "actual": observed.get(key)})
        for field, value in wanted.get("outputs", {}).items():
            if observed.get("outputs", {}).get(field) != value:
                issues.append({"step": step, "field": f"outputs.{field}",
                               "expected": value, "actual": observed.get("outputs", {}).get(field)})
    return issues


def _membership(case: dict, prediction: dict, observations: list[dict], oracle: Any) -> dict:
    traces = prediction["allowed_traces"]
    if observations in traces:
        return {"status": "pass", "reason": "allowed_trace_cache_hit",
                "proof": "model_witness", "evidence": prediction.get("exploration", {})}
    if prediction["complete"]:
        return {"status": "fail", "reason": "outside_complete_allowed_set",
                "proof": "complete_allowed_set",
                "first_divergence": first_divergence(traces, observations, True)}
    if oracle is None:
        return {"status": "inconclusive", "reason": "partial_allowed_set_cache_miss",
                "proof": None, "evidence": prediction.get("exploration", {})}
    try:
        verdict = oracle.check_case(case["id"], case["steps"], observations)
        if not isinstance(verdict, dict) or verdict.get("status") not in {"pass", "fail", "inconclusive"}:
            raise RuntimeError("membership oracle returned an invalid verdict")
        return verdict
    except (RuntimeError, OSError, ValueError) as error:
        return {"status": "inconclusive", "reason": "membership_query_error", "error": str(error)}


def compare(suite: dict, expected: dict, rows: list[dict], oracle: Any = None) -> dict:
    cases, predictions = validate_inputs(suite, expected)
    mask = suite["known_usage_mask"]
    goal = suite.get("generation", {}).get("goal")
    operation_target = None
    if goal in CRYPTO_GOALS:
        config = suite.get("objective_config")
        if (not isinstance(config, dict) or config.get("kind") != "structural_exercise"
                or config.get("goal") != goal):
            raise InputError(f"{goal}: structural objective_config required")
        operation_target = integer(config.get("target_slot"), "objective.target_slot", 15)
    requirement_bindings = {}
    card_contexts = {}
    cards = source_records = registry_entries = None
    if goal in REQUIREMENT_ORACLES:
        cards, source_records, registry_entries = _load_card_assets()
        if suite.get("environment", {"storage_status": ["normal"]}) != {"storage_status": ["normal"]}:
            raise InputError(f"{goal} requires the declared normal environment")
        binding_validator = REQUIREMENT_ORACLES[goal][0]
        for case in cases:
            raw_binding = case.get("requirement_binding", suite.get("requirement_binding"))
            binding = binding_validator(raw_binding, case["steps"], case["id"])
            requirement_bindings[case["id"]] = binding
            card_contexts[case["id"]] = _card_context(
                goal, binding, cards, source_records, registry_entries)
    case_index = {case["id"]: index for index, case in enumerate(cases)}
    inputs = {case["id"]: case for case in cases}
    records: dict[tuple[str, int], dict] = {}
    global_errors = []
    errors = {case["id"]: [] for case in cases}
    previous_rank = (-1, -1)
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            global_errors.append(f"record {number}: expected an object")
            continue
        case_id, index = row.get("case"), row.get("step")
        if not isinstance(case_id, str) or case_id not in case_index:
            global_errors.append(f"record {number}: unknown or missing case {case_id!r}")
            continue
        if type(index) is not int or not 0 <= index < len(inputs[case_id]["steps"]):
            message = f"record {number}: invalid/extraneous step {index!r} in {case_id}"
            global_errors.append(message)
            errors[case_id].append({"field": "record", "message": message})
            continue
        rank = (case_index[case_id], index)
        if rank <= previous_rank:
            message = f"record {number}: duplicate or out-of-order record {case_id}[{index}]"
            global_errors.append(message)
            errors[case_id].append({"step": index, "field": "record", "message": message})
        previous_rank = rank
        if (case_id, index) not in records:
            records[case_id, index] = row

    results = []
    compared_steps = output_assertions = 0
    for case in cases:
        case_id = case["id"]
        prediction = predictions[case_id]
        observations = []
        issues = list(errors[case_id])
        capture_error = None
        terminal = False
        for index, action in enumerate(case["steps"]):
            row = records.get((case_id, index))
            if row is None:
                if not terminal:
                    capture_error = "missing_actual_record"
                    issues.append({"step": index, "field": "record", "message": capture_error})
                break
            if terminal:
                capture_error = "actual_record_after_terminal_outcome"
                issues.append({"step": index, "field": "record", "message": capture_error})
                continue
            try:
                invoke = integer(row.get("invoke_result"), f"{case_id}[{index}].invoke_result", 0xFFFFFFFF)
                origin = integer(row.get("origin"), f"{case_id}[{index}].origin", 0xFFFFFFFF)
                if row.get("outcome") == "harness_error":
                    capture_error = "harness_error"
                    terminal = True
                    continue
                if row.get("outcome") == "panic":
                    if invoke != TARGET_DEAD or origin != ORIGIN_TEE:
                        raise InputError(f"{case_id}[{index}]: panic must be TARGET_DEAD from TEE")
                elif invoke != 0:
                    capture_error = "invocation_transport_error"
                    terminal = True
                    continue
                if (action["op"] in {"digest_final", "digest_extract"} and row.get("outcome") == "return"
                        and row.get("api_result") == 0):
                    raw_outputs = row.get("outputs")
                    hash_hex = raw_outputs.get("hashHex") if isinstance(raw_outputs, dict) else None
                    if (not isinstance(hash_hex, str) or len(hash_hex) > 128
                            or len(hash_hex) % 2
                            or any(char not in "0123456789abcdef" for char in hash_hex.lower())):
                        raise InputError(f"{case_id}[{index}].outputs.hashHex: invalid success hash bytes")
                if action.get("source_action") == "overwrite_release":
                    raw_outputs = row.get("outputs")
                    if (not isinstance(raw_outputs, dict)
                            or raw_outputs.get("sourceActionDone") is not True):
                        raise InputError(f"{case_id}[{index}]: tester source action not confirmed by TA")
                item = normalize_observation(row, action, mask, f"{case_id}[{index}]")
                observations.append(item)
                compared_steps += 1
                output_assertions += len(item["outputs"])
                terminal = item["outcome"] == "panic"
            except InputError as error:
                capture_error = "invalid_actual_record"
                issues.append({"step": index, "field": "record", "message": str(error)})
                terminal = True
        # Detect gaps followed by a later record, including records after panic.
        for index in range(len(case["steps"])):
            if (case_id, index) in records and index >= len(observations):
                if index > len(observations) - 1 and observations and observations[-1]["outcome"] == "panic":
                    capture_error = "actual_record_after_terminal_outcome"
                    if not any(i.get("step") == index for i in issues):
                        issues.append({"step": index, "field": "record", "message": capture_error})

        if issues and capture_error is None:
            capture_error = "invalid_actual_record_order"
        if capture_error:
            divergence = first_divergence(prediction["allowed_traces"], observations,
                                          prediction["complete"])
            if divergence and prediction["complete"]:
                membership = {"status": "fail", "reason": "outside_complete_allowed_prefix",
                              "proof": "complete_allowed_set", "first_divergence": divergence}
            else:
                membership = {"status": "inconclusive", "reason": capture_error}
        else:
            membership = _membership(case, prediction, observations, oracle)
        # The present Toy GP model does not model allocation resource failure.
        # First accept any explicitly allowed OOM path; otherwise retain its
        # established out-of-scope handling without hiding earlier mismatches.
        for index, item in enumerate(observations):
            if item["op"] not in {"alloc", "op_alloc"} or item["outcome"] != "return" or item["api_result"] != OUT_OF_MEMORY:
                continue
            modeled_oom = any(trace[:index + 1] == observations[:index + 1]
                              for trace in prediction["allowed_traces"])
            divergence = membership.get("first_divergence")
            earlier_failure = (membership["status"] == "fail" and divergence is not None
                               and type(divergence.get("step")) is int
                               and divergence["step"] < index)
            if membership["status"] == "fail" and not modeled_oom and not earlier_failure:
                membership = {"status": "inconclusive", "reason": "allocation_outside_model_resource_scope",
                              "previous_membership": membership}
            break
        status = membership["status"]
        model_conformance = status
        if membership.get("first_divergence"):
            issues.extend(diagnostic_issues(membership["first_divergence"]))
        if capture_error and issues:
            global_errors.append(f"{case_id}: capture/harness issue: {capture_error}")
        requirement_assessment = None
        if goal in REQUIREMENT_ORACLES:
            binding = requirement_bindings[case_id]
            card, registry_entry = card_contexts[case_id]
            # Digest bytes are an independent GP/reference assertion, not part
            # of the symbolic Maude trace projection. Keep them out of trace
            # membership while passing the raw public output to that checker.
            oracle_observations = observations
            if goal in {"digest-short-buffer", "digest-final-hash", "digest-accumulate", "digest-extract"}:
                oracle_observations = copy.deepcopy(observations)
                for index, item in enumerate(oracle_observations):
                    if item["op"] not in {"digest_final", "digest_extract"} or item["outcome"] != "return":
                        continue
                    raw = records.get((case_id, index), {}).get("outputs", {})
                    if isinstance(raw, dict) and "hashHex" in raw:
                        item["outputs"]["hashHex"] = raw["hashHex"].lower()
            if goal in {"populate-copy", "copy-material-derived"}:
                oracle_observations = copy.deepcopy(observations)
                for index, item in enumerate(oracle_observations):
                    raw = records.get((case_id, index), {}).get("outputs", {})
                    if not isinstance(raw, dict):
                        continue
                    if item["op"] == "populate" and "sourceActionDone" in raw:
                        item["outputs"]["sourceActionDone"] = raw["sourceActionDone"]
                    if item["op"] == "get_attr" and "attributeLength" in raw:
                        item["outputs"]["attributeLength"] = raw["attributeLength"]
            requirement_assessment = _assess_requirement(
                goal, binding, case["steps"], oracle_observations, mask,
                card, registry_entry, source_records, capture_error=capture_error)
            exercise = requirement_assessment["exercise"]
            objective = exercise if exercise in {"achieved", "missed"} else "ambiguous"
            model_objectives = []
            for trace in prediction["allowed_traces"]:
                candidate = _assess_requirement(
                    goal, binding, case["steps"], trace, mask,
                    card, registry_entry, source_records)["exercise"]
                model_objectives.append(candidate if candidate in {"achieved", "missed"} else "ambiguous")
            # The source-backed relation is independent of model membership:
            # even a weak/incorrect model cannot bless an observed AND violation.
            if requirement_assessment["status"] == "fail":
                status = "fail"
                issues.extend({**issue, "source_case_id": binding["source_case_id"]}
                              for issue in requirement_assessment["issues"])
            elif requirement_assessment["status"] == "inconclusive" and status == "pass":
                status = "inconclusive"
        elif goal in CRYPTO_GOALS:
            objective = (operation_objective_status(goal, case["steps"], observations, operation_target)
                         if capture_error is None else "not_assessed")
            model_objectives = [operation_objective_status(goal, case["steps"], trace, operation_target)
                                for trace in prediction["allowed_traces"]]
        else:
            objective = objective_status(goal, observations, mask) if status == "pass" else "not_assessed"
            model_objectives = [objective_status(goal, t, mask) for t in prediction["allowed_traces"]]
        if prediction["complete"] and model_objectives and all(o == "achieved" for o in model_objectives):
            guarantee = "guaranteed"
        elif "achieved" in model_objectives:
            guarantee = "possible"
        elif prediction["complete"] and model_objectives and all(o == "missed" for o in model_objectives):
            guarantee = "missed"
        else:
            guarantee = "unknown"
        determinism = ("nondeterministic" if len(prediction["allowed_traces"]) > 1
                       else "deterministic" if prediction["complete"] else "unknown")
        results.append({"id": case_id, "kind": case["kind"], "status": status,
                        "conformance": model_conformance, "model_conformance": model_conformance,
                        "reason": ("requirement_relation_failed" if requirement_assessment is not None
                                   and requirement_assessment["status"] == "fail" else membership.get("reason")),
                        "issues": issues,
                        "membership": membership, "actual_observations": observations,
                        "first_divergence": membership.get("first_divergence"),
                        "objective": {"goal": goal, "status": objective,
                                      "model_guarantee": guarantee},
                        "determinism": determinism,
                        "cached_allowed_trace_count": len(prediction["allowed_traces"]),
                        "allowed_set_complete": prediction["complete"]})
        if requirement_assessment is not None:
            results[-1]["requirement_assessment"] = requirement_assessment

    counts = Counter(result["status"] for result in results)
    objective_counts = Counter(result["objective"]["status"] for result in results)
    status = ("fail" if counts["fail"] else
              "inconclusive" if global_errors or counts["inconclusive"] else "pass")
    report = {"schema_version": 2, "status": status, "gp_version": suite["gp_version"],
            "synthetic": False, "oracle": "whole_observation_trace_membership",
            "case_count": len(cases), "passed": counts["pass"], "failed": counts["fail"],
            "inconclusive": counts["inconclusive"], "global_errors": global_errors,
            "capture_status": "error" if global_errors else "ok",
            "pass_objective_achieved": sum(r["status"] == "pass" and r["objective"]["status"] == "achieved" for r in results),
            "pass_objective_missed": sum(r["status"] == "pass" and r["objective"]["status"] == "missed" for r in results),
            "objective_counts": dict(objective_counts),
            "coverage": {
                "scope": "Declared API domain only; not complete GP API conformance coverage",
                "case_kinds": dict(Counter(case["kind"] for case in cases)),
                "expected_api_calls": sum(len(case["steps"]) for case in cases),
                "observed_api_calls": len(rows), "compared_api_calls": compared_steps,
                "compared_output_fields": output_assertions,
                "observed_operation_counts": dict(Counter(row.get("op", "<missing>") for row in rows if isinstance(row, dict))),
                "observed_outcome_counts": dict(Counter(row.get("outcome", "<missing>") for row in rows if isinstance(row, dict))),
                "known_usage_mask": mask,
                "determinism": dict(Counter(r["determinism"] for r in results)),
            }, "cases": results}
    if goal in REQUIREMENT_ORACLES:
        section = {"usage-reset": "5_6_3", "usage-transition": "5_5_2",
                   "null-response": "NULL_handle", "null-noop": "NULL_noop",
                   "object-independence": "object_frame", "populate-lifecycle": "5_6_3_5_6_4",
                   "populate-twice": "5_6_4_initialized_destination",
                   "copy-attributes": "5_6_6_copy_attributes",
                   "operation-null-noop": "6_2_2_operation_null",
                   "operation-same-key": "6_2_7_same_key",
                   "operation-copy-incompatible": "6_2_8_copy_mode",
                   "operation-copy-oversize": "6_2_8_copy_key_size",
                   "close-null": "5_5_5_close_null",
                   "generate-key": "5_6_7_generate_key",
                   "operation-info-initial": "6_2_3_initial_info",
                   "operation-copy-success": "6_2_8_copy_state",
                   "operation-copy-unkeyed": "6_2_8_copy_unkeyed",
                   "digest-short-buffer": "6_3_2_short_buffer",
                   "digest-final-hash": "6_3_2_final_hash",
                   "operation-reset-keyed": "6_2_5_reset_keyed",
                   "object-info-initial": "5_5_1_initial_info",
                   "allocate-initial": "5_6_1_initial_allocation",
                   "operation-info-multiple-short": "6_2_4_short_buffer",
                   "operation-info-multiple-full": "6_2_4_full_info",
                   "populate-copy": "5_6_4_populate_copy",
                   "copy-material-derived": "5_6_6_5_6_4_inferred_copy_independence",
                   "generate-key-repeated": "5_6_7_initialized_object",
                   "generate-key-oversized": "5_6_7_excessive_key_size",
                   "operation-reset-unkeyed": "6_2_5_key_unset",
                   "operation-clear-key": "6_2_6_clear_key",
                   "digest-accumulate": "6_3_1_accumulate",
                   "digest-extract": "6_3_3_extract"}[goal]
        report["oracle"] = f"whole_observation_trace_membership_and_independent_GP_{section}_relation"
        report["requirement_coverage"] = {
            "binding_status": "partial_binding",
            "apis": sorted({b["api"] for b in requirement_bindings.values()}),
            "source_cases": sorted({source_id for b in requirement_bindings.values()
                                    for source_id in b.get("source_case_ids", [b["source_case_id"]])}),
            "derived_objective_ids": sorted({b["source_case_id"] for b in requirement_bindings.values()
                                             if b["source_case_id"].startswith("DERIVED-")}),
            "usage_bits": sorted({b["usage_bit"] for b in requirement_bindings.values() if "usage_bit" in b}),
            "assessment_counts": dict(Counter(r["requirement_assessment"]["status"] for r in results)),
            "applicability_counts": dict(Counter(r["requirement_assessment"]["applicability"] for r in results)),
            "exercise_counts": dict(Counter(r["requirement_assessment"]["exercise"] for r in results)),
            "scope": ("Two AES transient objects; CopyObjectAttributes1 return/Panic and public object metadata only; secret attribute bytes and persistent/subtype cases unbound" if goal == "copy-attributes" else
                      "One AES transient object; CloseObject(NULL) void return and six public GetObjectInfo1 fields only" if goal == "close-null" else
                      "Fresh AES-128 transient object; GenerateKey success return only; random material and post-state unbound" if goal == "generate-key" else
                      "Fresh AES-CBC or XTS operations; defined GetOperationInfo fields, excluding cipher digestLength and unset AES-CBC single-key keySize" if goal == "operation-info-initial" else
                      "Compatible AES-CBC operation copy under normal crypto hardware; public state projection only, secret key bytes unbound" if goal == "operation-copy-success" else
                      "Compatible unkeyed AES-CBC copy under normal crypto hardware; defined public metadata excluding unset keySize, keyed destination clearing unbound" if goal == "operation-copy-unkeyed" else
                      "SHA-256 short output buffer followed by same-handle retry; return code, length and final hash projection only" if goal in {"digest-short-buffer", "digest-final-hash"} else
                      "Initial SHA-256 full-length DigestExtract at 32/64-byte capacity; return, length and independently checked empty-input hash; prior updates and subsequent extraction unbound" if goal == "digest-extract" else
                      "Keyed AES-CBC reset; public metadata projection only, secret key bytes unbound" if goal == "operation-reset-keyed" else
                      "Fresh AES 128/192/256 transient object; six public Info fields and low seven usage bits, handleFlags unbound" if goal in {"object-info-initial", "allocate-initial"} else
                      "AES-CBC/XTS operation; 0/32-byte InfoMultiple SHORT_BUFFER and required size from GP outbuf/layout clauses" if goal == "operation-info-multiple-short" else
                      "Fresh AES-CBC/XTS operation; full 40/48-byte InfoMultiple fields and required size from GP outbuf/layout clauses" if goal == "operation-info-multiple-full" else
                      "AES-XTS same initialized key object; raw SECURITY return only" if goal == "operation-same-key" else
                      "Two AES-CBC operations; selected incompatible CopyOperation Panic partition only" if goal.startswith("operation-copy-") else
                      "One live AES operation; FreeOperation(NULL) void return and defined GetOperationInfo fields, excluding unset AES-CBC keySize" if goal == "operation-null-noop" else
                      "AES-128 Populate with post-call caller buffer overwrite/release; exact original SECRET_VALUE bytes and output length after retrieval" if goal == "populate-copy" else
                      "Inferred GP §5.6.6+§5.6.4 relation: AES-128 copied destination retains exact material after source free; no unstructured card completion claimed" if goal == "copy-material-derived" else
                      "Isolated GP Panic fixture: " + binding["scope"]["fixture"] + "; other invalid-state/handle variants remain unbound" if goal in {"generate-key-repeated", "generate-key-oversized", "operation-reset-unkeyed"} else
                      binding["scope"]["fixture"] + "; " + binding["scope"]["observed_projection"] if goal in {"operation-clear-key", "digest-accumulate"} else
                      "AES initialized Reset/repopulation and duplicate-initialization partitions; explicit key lengths; public metadata and return/Panic only; no key-byte/zeroization proof" if goal.startswith("populate-") else
                      "NULL handle response only; no stale/foreign handle coverage" if goal == "null-response" else
                      "Uninitialized AES-128 transient objects and public six-field metadata projection only; not complete source-case or template coverage"),
        }
    if goal in CRYPTO_GOALS:
        report["objective_scope"] = {
            **suite["objective_config"],
            "correctness_oracle": "whole GP-model observation-history membership",
            "source_obligation_coverage": "not claimed; structural exercise only",
            "metadata_projection": "operation flags 0x1e0000, usage bits 0x7f, operation info output size",
        }
    return report


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def calibration_membership(suite: dict, expected: dict, rows: list[dict],
                           case_id: str, oracle: Any = None) -> dict:
    """Establish a control's expected verdict independently of compare()."""
    cases, predictions = validate_inputs(suite, expected)
    case = next(case for case in cases if case["id"] == case_id)
    captured = [row for row in rows if row.get("case") == case_id]
    observations = []
    try:
        for index, row in enumerate(captured):
            if index >= len(case["steps"]) or row.get("step") != index:
                raise InputError("control contains incomplete or unordered records")
            if observations and observations[-1]["outcome"] == "panic":
                raise InputError("control contains records after panic")
            if row.get("outcome") == "panic":
                if row.get("invoke_result") != TARGET_DEAD or row.get("origin") != ORIGIN_TEE:
                    raise InputError("control panic is not a TEE panic")
            elif row.get("invoke_result") != 0:
                raise InputError("control contains a transport/harness error")
            observations.append(normalize_observation(
                row, case["steps"][index], suite["known_usage_mask"], "calibration"))
        if not observations or (len(observations) != len(case["steps"])
                                and observations[-1]["outcome"] != "panic"):
            raise InputError("control is missing observations")
    except InputError as error:
        return {"status": "inconclusive", "reason": "control_capture_error", "detail": str(error)}
    prediction = predictions[case_id]
    if observations in prediction["allowed_traces"]:
        return {"status": "pass", "reason": "independent_allowed_cache_hit"}
    if prediction["complete"]:
        return {"status": "fail", "reason": "independent_complete_set_exclusion"}
    if oracle is not None:
        try:
            verdict = oracle.check_case(case_id, case["steps"], observations)
            if isinstance(verdict, dict) and verdict.get("status") in {"pass", "fail", "inconclusive"}:
                return verdict
        except (RuntimeError, OSError, ValueError) as error:
            return {"status": "inconclusive", "reason": "control_membership_error", "detail": str(error)}
    return {"status": "inconclusive", "reason": "control_partial_cache_miss"}


def calibrate(suite: dict, expected: dict, rows: list[dict], directory: Path,
              oracle: Any = None) -> dict:
    """Negative controls are applicable only when model exclusion is proven."""
    directory.mkdir(parents=True, exist_ok=True)
    write_json(directory / "suite.json", suite)
    write_json(directory / "expected.json", expected)
    trials = []
    for name, field in (("return_code", "api_result"), ("usage", "outputs.objectUsage"),
                        ("operation_flags", "outputs.handleState"),
                        ("operation_key_size", "outputs.keySize"),
                        ("operation_size", "outputs.operationSize")):
        mutated = copy.deepcopy(rows)
        selected = None
        for row in mutated:
            if row.get("outcome") != "return" or row.get("invoke_result") != 0:
                continue
            if name == "return_code" and row.get("api_result") == 0:
                row["api_result"] = 0xFFFF0006
                selected = row
                break
            if name == "usage" and row.get("op") == "info" and type(row.get("outputs", {}).get("objectUsage")) is int:
                row["outputs"]["objectUsage"] ^= 0x02
                selected = row
                break
            if row.get("op") in {"op_info", "op_info_multiple"}:
                output = row.get("outputs", {})
                if (name == "operation_size" and row["op"] == "op_info_multiple"
                        and row.get("api_result") in {0, SHORT_BUFFER}
                        and type(output.get("operationSize")) is int):
                    output["operationSize"] ^= 1
                    selected = row
                    break
                if name == "operation_flags" and type(output.get("handleState")) is int:
                    output["handleState"] ^= 0x40000
                    selected = row
                    break
                if name == "operation_key_size":
                    if row["op"] == "op_info" and type(output.get("keySize")) is int:
                        output["keySize"] ^= 128
                        selected = row
                        break
                    keys = output.get("keyInformation")
                    if (isinstance(keys, list) and keys and isinstance(keys[0], dict)
                            and type(keys[0].get("keySize")) is int):
                        keys[0]["keySize"] ^= 128
                        field = "outputs.keyInformation[0].keySize"
                        selected = row
                        break
        if selected is None:
            trials.append({"mutation": name, "synthetic": True, "applicable": False,
                           "detected": None, "reason": "no_suitable_observation"})
            continue
        trace_path = directory / f"synthetic_{name}.actual.jsonl"
        trace_path.write_text("".join(json.dumps(row, separators=(",", ":")) + "\n" for row in mutated))
        control = calibration_membership(suite, expected, mutated, selected["case"], oracle=oracle)
        report = compare(suite, expected, mutated, oracle=oracle)
        selected_case = next(case for case in report["cases"] if case["id"] == selected["case"])
        outside = control["status"] == "fail"
        reason = ("proven_outside_model" if outside else "mutation_is_model_allowed"
                  if control["status"] == "pass" else "mutation_membership_inconclusive")
        detected = selected_case["status"] == "fail" if outside else None
        report.update({"synthetic": True,
                       "purpose": "Comparator calibration only; not an OP-TEE execution result",
                       "mutation": name, "detected": detected, "negative_control_applicable": outside,
                       "control_membership": control})
        write_json(directory / f"synthetic_{name}.summary.json", report)
        trials.append({"mutation": name, "synthetic": True, "applicable": outside,
                       "detected": detected, "reason": reason, "control_membership": control,
                       "case": selected["case"], "step": selected["step"],
                       "field": field, "trace": str(trace_path.resolve())})
    applicable = [trial for trial in trials if trial["applicable"]]
    result = {"synthetic": True, "purpose": "Comparator calibration only",
              "all_detected": all(trial["detected"] for trial in applicable),
              "applicable_count": len(applicable), "skipped_count": len(trials) - len(applicable),
              "trials": trials}
    write_json(directory / "calibration.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, required=True)
    parser.add_argument("--expected", type=Path, required=True)
    parser.add_argument("--actual", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--root", type=Path, help="enable Maude queries on partial cache misses")
    parser.add_argument("--timeout", type=int, default=180, help="seconds per live oracle query")
    parser.add_argument("--depth", type=int, help="optional rewrite-depth bound; misses stay inconclusive")
    parser.add_argument("--oracle-evidence", type=Path)
    parser.add_argument("--self-test", action="store_true",
                        help="check explicitly synthetic observations against the allowed set")
    args = parser.parse_args()
    try:
        suite = json.loads(args.suite.read_text())
        expected = json.loads(args.expected.read_text())
        rows = read_jsonl(args.actual)
        oracle = None
        if args.root:
            import model_adapter
            oracle = model_adapter.AllowedTraceOracle(
                args.root.resolve(), suite, expected, timeout=args.timeout,
                depth=args.depth, evidence_dir=args.oracle_evidence or args.output.parent / "oracle-evidence")
        report = compare(suite, expected, rows, oracle=oracle)
        report["inputs"] = {
            name: {"path": str(path.resolve()), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            for name, path in (("suite", args.suite), ("expected", args.expected), ("actual", args.actual))}
        if args.self_test:
            report["comparator_calibration"] = calibrate(
                suite, expected, rows, args.output.parent / "calibration", oracle=oracle)
            if not report["comparator_calibration"]["all_detected"]:
                report["status"] = "fail"
                report["global_errors"].append("synthetic comparator calibration was not detected")
        write_json(args.output, report)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as error:
        report = {"schema_version": 2, "status": "fail", "synthetic": False,
                  "global_errors": [f"input/comparator error: {error}"]}
        write_json(args.output, report)
        print(report["global_errors"][0])
        return 1
    print(f"{report['status'].upper()}: cases={report['case_count']} "
          f"pass={report['passed']} fail={report['failed']} inconclusive={report['inconclusive']}; "
          f"objective_missed={report['pass_objective_missed']}; "
          f"observed_calls={report['coverage']['observed_api_calls']}")
    if args.self_test:
        calibration = report["comparator_calibration"]
        detected = sum(trial["detected"] is True for trial in calibration["trials"])
        print(f"Synthetic comparator calibration: {detected}/{calibration['applicable_count']} detected; "
              f"{calibration['skipped_count']} not applicable")
    print(f"Summary: {args.output.resolve()}")
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
