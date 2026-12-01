"""Public-observation checks for two scoped GP 1.3.1 DigestDoFinal cards.

GP 1.3.1, §6.3.2, p.204, and [outbuf] §3.4.4, p.50:
* Return Code: a too-short output buffer for a non-XOF digest produces
  TEE_ERROR_SHORT_BUFFER without finalizing the operation.
* Description: a successful final computes the digest and resets the operation.

The Maude digest value is symbolic.  Exact SHA-256 bytes are checked here
against Python's independent hashlib using only known tester-supplied bytes.
"""
from __future__ import annotations

import hashlib
from typing import Any


SHORT_CARD = "GP131-TEE_DigestDoFinal-short_nonxof"
FINAL_CARD = "GP131-TEE_DigestDoFinal-final_hash"
SHA256_ALGORITHM = 0x50000004
DIGEST_MODE = 5
SHA256_BYTES = 32
TEE_ERROR_SHORT_BUFFER = 0xFFFF0010


def _valid_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) % 2 or len(value) > 128:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _validate(binding: Any, steps: Any, card: str) -> int:
    if (not isinstance(binding, dict) or binding.get("source_case_id") != card
            or binding.get("api") != "TEE_DigestDoFinal"
            or binding.get("status") != "partial_binding"
            or not isinstance(binding.get("scope"), dict) or not binding["scope"]):
        raise ValueError("digest: unsupported GP card or unreviewed scope")
    slot = binding.get("watched_slot")
    if type(slot) is not int or slot < 0:
        raise ValueError("digest: watched_slot must identify a live digest operation")
    if not isinstance(steps, list) or not steps:
        raise ValueError("digest: nonempty API call sequence required")
    for index, step in enumerate(steps):
        if not isinstance(step, dict) or step.get("op") not in {
            "op_alloc", "op_info", "digest_update", "digest_final", "op_free"
        }:
            raise ValueError(f"digest step {index}: call outside the scoped SHA-256 protocol")
        if type(step.get("slot")) is not int or step["slot"] != slot:
            raise ValueError(f"digest step {index}: operation slot outside the binding")
        op = step["op"]
        if op == "op_alloc" and (step.get("algorithm") != SHA256_ALGORITHM
                                   or step.get("mode") != DIGEST_MODE
                                   or step.get("bits") != 0):
            raise ValueError(f"digest step {index}: only SHA-256 digest allocation is bound")
        if op in {"digest_update", "digest_final"} and not _valid_hex(step.get("data_hex")):
            raise ValueError(f"digest step {index}: known 0..64-byte hex input required")
        if op == "digest_final" and (type(step.get("hash_capacity")) is not int
                                      or not 0 <= step["hash_capacity"] <= 64):
            raise ValueError(f"digest step {index}: output capacity must be 0..64 bytes")
    return slot


def _assessment(binding: dict, unbound: list[str]) -> dict:
    return {
        **{key: binding[key] for key in ("template", "api", "source_case_id",
                                         "instance_id") if key in binding},
        "watched_slot": binding["watched_slot"],
        "binding_status": "partial_binding", "scope": binding["scope"],
        "applicability": "not_established", "exercise": "missed",
        "status": "not_applicable", "issues": [], "witness_indices": None,
        "protocols": [], "unbound_clauses": unbound,
    }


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
            result["issues"].append({"field": "observation", "message": capture_error})
    elif capture_error:
        result.update({"applicability": "unknown", "exercise": "unknown",
                       "status": "inconclusive"})
        result["issues"] = [{"field": "observation", "message": capture_error}]
    else:
        result["reason"] = missed_reason
    return result


def _response(observations: list[dict], index: int) -> dict | None:
    if index >= len(observations):
        return None
    observation = observations[index]
    return observation if isinstance(observation, dict) else None


def _returned(observation: dict | None, code: int | None) -> bool:
    return (observation is not None and observation.get("outcome") == "return"
            and observation.get("invoke_result", 0) == 0
            and observation.get("api_result") == code)


def _hash_len(observation: dict | None) -> int | None:
    outputs = observation.get("outputs") if observation else None
    value = outputs.get("hashLen") if isinstance(outputs, dict) else None
    return value if type(value) is int else None


def _hash_hex(observation: dict | None) -> str | None:
    outputs = observation.get("outputs") if observation else None
    value = outputs.get("hashHex") if isinstance(outputs, dict) else None
    return value if isinstance(value, str) else None


def _protocols(steps: list[dict], observations: list[dict]):
    """Yield short-final / immediate retry pairs with known input history.

    A successful allocation and successful updates establish the public
    fixture. A short final cannot consume input of its own in this restricted
    protocol; both finals have an empty chunk, making retry unambiguous.
    """
    allocated = False
    saw_nonempty_update = False
    input_bytes = bytearray()
    for index, step in enumerate(steps):
        op = step["op"]
        if op == "op_alloc":
            allocated = _returned(_response(observations, index), 0)
            saw_nonempty_update = False
            input_bytes.clear()
        elif op == "op_free":
            allocated = False
            saw_nonempty_update = False
            input_bytes.clear()
        elif op == "digest_update":
            if allocated and _returned(_response(observations, index), None):
                chunk = bytes.fromhex(step["data_hex"])
                input_bytes.extend(chunk)
                saw_nonempty_update |= bool(chunk)
            else:
                allocated = False
                saw_nonempty_update = False
        elif op == "digest_final" and allocated:
            if (saw_nonempty_update and
                    step["hash_capacity"] < SHA256_BYTES and step["data_hex"] == ""
                    and index + 1 < len(steps)
                    and steps[index + 1]["op"] == "digest_final"
                    and steps[index + 1]["data_hex"] == ""
                    and steps[index + 1]["hash_capacity"] >= SHA256_BYTES):
                yield index, index + 1, bytes(input_bytes)
            # Any final other than an observed short-buffer error resets the
            # known input history. The full retry is visited in the next loop.
            if not _returned(_response(observations, index), TEE_ERROR_SHORT_BUFFER):
                input_bytes.clear()
                saw_nonempty_update = False


def _new_protocol(short: int, retry: int) -> dict:
    return {
        "applicability": "established", "exercise": "unknown",
        "status": "inconclusive", "issues": [],
        "witness_indices": {"short_final": short, "retry_final": retry},
    }


def _issue(protocol: dict, step: int, field: str, expected: Any,
           actual: Any, message: str) -> None:
    protocol["issues"].append({"step": step, "field": field,
                               "expected": expected, "actual": actual,
                               "message": message})


def assess_digest_short_buffer(binding: dict, steps: list[dict],
                               observations: list[dict], mask: int = 0x7F,
                               capture_error: str | None = None) -> dict:
    """Check SHORT_BUFFER, 32-byte required length, and successful retry."""
    del mask
    _validate(binding, steps, SHORT_CARD)
    result = _assessment(binding, ["non-SHA-256 digests", "nonempty final chunk",
                                   "complete hidden operation state",
                                   "exact retained input bytes (checked by final-hash card)"])
    for short_index, retry_index, _ in _protocols(steps, observations):
        protocol = _new_protocol(short_index, retry_index)
        result["protocols"].append(protocol)
        short = _response(observations, short_index)
        if short is None:
            protocol["issues"].append({"step": short_index, "field": "observation",
                                       "message": "Short-buffer final response missing"})
            continue
        protocol["exercise"] = "achieved"
        if not _returned(short, TEE_ERROR_SHORT_BUFFER):
            protocol["status"] = "fail"
            _issue(protocol, short_index, "api_result", TEE_ERROR_SHORT_BUFFER,
                   short.get("api_result"), "A 31-byte SHA-256 output buffer must be rejected")
        if _hash_len(short) != SHA256_BYTES:
            protocol["status"] = "fail"
            _issue(protocol, short_index, "outputs.hashLen", SHA256_BYTES,
                   _hash_len(short), "The required SHA-256 output length must be returned")
        retry = _response(observations, retry_index)
        if retry is None:
            protocol["issues"].append({"step": retry_index, "field": "observation",
                                       "message": "Immediate retry response missing"})
            continue
        if not _returned(retry, 0):
            protocol["status"] = "fail"
            _issue(protocol, retry_index, "api_result", 0,
                   retry.get("api_result"), "Retry on the same handle must succeed")
        if _hash_len(retry) != SHA256_BYTES:
            protocol["status"] = "fail"
            _issue(protocol, retry_index, "outputs.hashLen", SHA256_BYTES,
                   _hash_len(retry), "Retry must report the SHA-256 output length")
        if protocol["status"] == "inconclusive":
            protocol["status"] = "pass"
    return _finish(result, capture_error, "no_live_SHA256_short_buffer_retry_protocol")


def assess_digest_final_hash(binding: dict, steps: list[dict],
                             observations: list[dict], mask: int = 0x7F,
                             capture_error: str | None = None) -> dict:
    """Check successful retry bytes against independent SHA-256 of known data."""
    del mask
    _validate(binding, steps, FINAL_CARD)
    result = _assessment(binding, ["non-SHA-256 digests", "nonempty final chunk",
                                   "post-success reusability and hidden reset state"])
    for short_index, retry_index, data in _protocols(steps, observations):
        protocol = _new_protocol(short_index, retry_index)
        result["protocols"].append(protocol)
        short = _response(observations, short_index)
        if short is None:
            protocol["issues"].append({"step": short_index, "field": "observation",
                                       "message": "Prerequisite short-buffer response missing"})
            continue
        if not _returned(short, TEE_ERROR_SHORT_BUFFER):
            protocol["issues"].append({"step": short_index, "field": "api_result",
                                       "message": "Prerequisite short-buffer response not observed"})
            continue
        retry = _response(observations, retry_index)
        if retry is None:
            protocol["issues"].append({"step": retry_index, "field": "observation",
                                       "message": "Final hash response missing"})
            continue
        protocol["exercise"] = "achieved"
        expected = hashlib.sha256(data).hexdigest()
        if not _returned(retry, 0):
            protocol["status"] = "fail"
            _issue(protocol, retry_index, "api_result", 0, retry.get("api_result"),
                   "The SHA-256 final retry must succeed")
        if _hash_len(retry) != SHA256_BYTES:
            protocol["status"] = "fail"
            _issue(protocol, retry_index, "outputs.hashLen", SHA256_BYTES,
                   _hash_len(retry), "SHA-256 output length must be 32 bytes")
        if _hash_hex(retry) != expected:
            protocol["status"] = "fail"
            _issue(protocol, retry_index, "outputs.hashHex", expected,
                   _hash_hex(retry), "Returned digest differs from independent SHA-256")
        if protocol["status"] == "inconclusive":
            protocol["status"] = "pass"
    return _finish(result, capture_error, "no_known_SHA256_final_retry_protocol")
