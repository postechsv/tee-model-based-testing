"""Independent public GP 1.3.1 §6.2.6 oracle for SetOperationKey(NULL).

This scoped AES-128 witness checks public key configuration. It cannot
inspect whether old secret bytes were zeroized in
private memory, so that clause remains unbound.
"""
from __future__ import annotations

from typing import Any


CARD = "GP131-TEE_SetOperationKey-clear_key"
AES = 0xA0000010
AES_CBC_NOPAD = 0x10000110
KEY_SET = 0x00040000
DEFINED_FLAGS = 0x00020000 | KEY_SET | 0x00080000 | 0x00100000
CALLS = ("alloc", "populate", "op_alloc", "op_set_key", "op_info_multiple",
         "op_set_key", "op_info_multiple")
UNCHANGED = ("algorithm", "operationClass", "mode", "digestLength",
             "maxKeySize", "operationSize", "numberOfKeys")


def _returned(row: Any, result: int | None) -> bool:
    return (isinstance(row, dict) and row.get("outcome") == "return"
            and row.get("api_result") == result)


def _info(row: Any) -> dict | None:
    if not _returned(row, 0):
        return None
    output = row.get("outputs")
    if not isinstance(output, dict):
        return None
    if any(type(output.get(field)) is not int for field in
           (*UNCHANGED, "handleState", "operationState")):
        return None
    keys = output.get("keyInformation")
    if (output["operationSize"] != 40 or output["numberOfKeys"] != 1
            or not isinstance(keys, list) or len(keys) != 1
            or not isinstance(keys[0], dict)
            or type(keys[0].get("keySize")) is not int
            or type(keys[0].get("requiredKeyUsage")) is not int):
        return None
    return output


def _fixture(binding: dict, steps: list[dict]) -> tuple[int, int]:
    if (binding.get("source_case_id") != CARD
            or binding.get("api") != "TEE_SetOperationKey"
            or binding.get("template") != "state_transition"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict)):
        raise ValueError("unreviewed SetOperationKey clear-key binding")
    key, operation = binding.get("actor_slot"), binding.get("watched_slot")
    if (type(key) is not int or type(operation) is not int or key < 0
            or operation < 0 or key == operation):
        raise ValueError("invalid object or operation witness slot")
    if len(steps) != 7 or tuple(row.get("op") for row in steps) != CALLS:
        raise ValueError("clear-key witness requires the seven-call scoped protocol")
    if (steps[0] != {"op": "alloc", "object_type": AES, "bits": 128, "slot": key}
            or steps[1].get("slot") != key
            or not isinstance(steps[1].get("key_hex"), str)
            or len(steps[1]["key_hex"]) != 32
            or steps[2] != {"op": "op_alloc", "algorithm": AES_CBC_NOPAD,
                            "mode": 0, "bits": 128, "slot": operation}
            or steps[3] != {"op": "op_set_key", "slot": operation, "key_slot": key}
            or steps[4] != {"op": "op_info_multiple", "slot": operation,
                            "operation_size": 40}
            or steps[5] != {"op": "op_set_key", "slot": operation, "key_slot": -1}
            or steps[6] != {"op": "op_info_multiple", "slot": operation,
                            "operation_size": 40}):
        raise ValueError("unreviewed clear-key arguments or slot relation")
    try:
        bytes.fromhex(steps[1]["key_hex"])
    except ValueError as error:
        raise ValueError("invalid explicit AES key bytes") from error
    return key, operation


def assess_clear_key(binding: dict, steps: list[dict], observations: list[dict],
                     mask: int = 0x7F, capture_error: str | None = None) -> dict:
    """Evaluate only the GP public projection from actual normalized observations."""
    del mask
    key, operation = _fixture(binding, steps)
    result = {
        **{name: binding[name] for name in ("template", "api", "source_case_id",
                                             "instance_id") if name in binding},
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [], "unbound_clauses": [
            "private-memory destruction of old secret bytes",
            "other algorithms, modes, key sizes, and persistent key objects",
        ],
    }
    if len(observations) < 5 or not all(_returned(observations[i], 0)
                                        for i in (0, 1, 2, 3)):
        if capture_error:
            result.update({"applicability": "unknown", "exercise": "unknown",
                           "status": "inconclusive", "issues": [
                               {"field": "observation", "message": capture_error}]})
        return result
    before = _info(observations[4])
    if (before is None or before["keyInformation"][0]["keySize"] != 128
            or not before["handleState"] & KEY_SET
            or before["operationState"] != 0):
        return result
    protocol = {"applicability": "established", "exercise": "achieved",
                "status": "pass", "issues": [], "witness_indices": {
                    "key_allocation": 0, "key_initialization": 1,
                    "operation_allocation": 2, "key_programming": 3,
                    "before_info": 4, "clear_call": 5, "after_info": 6,
                    "key_slot": key,
                    "operation_slot": operation,
                }}
    result["protocols"].append(protocol)

    def issue(index: int, field: str, expected: Any, actual: Any, message: str) -> None:
        protocol["status"] = "fail"
        protocol["issues"].append({"step": index, "field": field,
                                   "expected": expected, "actual": actual,
                                   "message": message})

    if len(observations) <= 5:
        protocol.update({"exercise": "unknown", "status": "inconclusive"})
        protocol["issues"].append({"step": 5, "field": "observation",
                                   "message": "SetOperationKey(NULL) response missing"})
    elif not _returned(observations[5], 0):
        issue(5, "clear_response", {"outcome": "return", "api_result": 0},
              observations[5], "TEE_HANDLE_NULL must clear the programmed key")
    if len(observations) <= 6:
        if protocol["status"] != "fail":
            protocol["status"] = "inconclusive"
        protocol["issues"].append({"step": 6, "field": "observation",
                                   "message": "Post-clear GetOperationInfoMultiple missing"})
    else:
        after = _info(observations[6])
        if after is None:
            issue(6, "after_info", "normal public operation information",
                  observations[6], "Cannot observe key state after clearing")
        else:
            for field in UNCHANGED:
                if after[field] != before[field]:
                    issue(6, "outputs." + field, before[field], after[field],
                          "Clearing the key changed unrelated operation metadata")
            for field in ("keySize", "requiredKeyUsage"):
                if field == "keySize":
                    expected = 0
                else:
                    expected = before["keyInformation"][0][field]
                actual = after["keyInformation"][0][field]
                if actual != expected:
                    issue(6, "outputs.keyInformation[0]." + field,
                          expected, actual,
                          "A cleared operation must expose the GP key-information state")
            if after["operationState"] != 0:
                issue(6, "outputs.operationState", 0, after["operationState"],
                      "The cleared operation must be initial")
            if after["handleState"] & KEY_SET:
                issue(6, "outputs.handleState.KEY_SET", 0,
                      after["handleState"] & KEY_SET,
                      "KEY_SET remained asserted after clearing")
            if after["handleState"] & DEFINED_FLAGS & ~KEY_SET:
                issue(6, "outputs.handleState", 0,
                      after["handleState"] & DEFINED_FLAGS,
                      "The cleared initial operation has unexpected defined flags")
    result.update({
        "applicability": "established", "exercise": protocol["exercise"],
        "status": "fail" if protocol["status"] == "fail" else
                  "inconclusive" if protocol["status"] == "inconclusive" or capture_error
                  else "pass",
        "issues": [{**item, "protocol_index": 0} for item in protocol["issues"]],
        "witness_indices": protocol["witness_indices"],
        "protocol_counts": {
            "applicable": 1, "completed": int(protocol["exercise"] == "achieved"),
            "passed": int(protocol["status"] == "pass"),
            "failed": int(protocol["status"] == "fail"),
            "incomplete": int(protocol["status"] == "inconclusive"),
        },
    })
    return result
