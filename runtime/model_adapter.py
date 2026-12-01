#!/usr/bin/env python3
"""Run the upstream GP Maude rules on toy IR and serialize their observations.

There is deliberately no Python object/usage/reset state machine here.
All state transitions, including handle allocation and panic, run in Maude.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any


HANDLE_SLOTS = 16
AES_TYPE = 0xA0000010
KNOWN_USAGE_MASK = 0x7F
OPERATION_HANDLE_MASK = 0x001E0000
ALGORITHMS = {0x10000110: "algAesCbcNopad", 0x10000410: "algAesXts",
              0x50000004: "algSha256"}
MODES = {0: "modeEncrypt", 1: "modeDecrypt", 5: "modeDigest"}
OPERATION_STATES = {0: "initial", 1: "active", 2: "extract"}
OP_INFO_CAPACITY_MAX = 256
USAGE_ATOMS = (
    "usageExtractable", "usageEncrypt", "usageDecrypt", "usageMac",
    "usageSign", "usageVerify", "usageDerive",
)
RETURN_CODES = {
    "success": 0,
    "noReturnCode": None,
    "errorOutOfMemory": 0xFFFF000C,
    "errorNotSupported": 0xFFFF000A,
    "errorBadParameters": 0xFFFF0006,
    "errorSecurity": 0xFFFF000F,
    "errorShortBuffer": 0xFFFF0010,
}


class ModelError(RuntimeError):
    pass


class _GpOperationInfoKey(ctypes.Structure):
    """GP Internal Core API 1.3.1 §6.1.3 public C layout."""

    _fields_ = [("keySize", ctypes.c_uint32),
                ("requiredKeyUsage", ctypes.c_uint32)]


class _GpOperationInfoMultipleHeader(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in (
        "algorithm", "operationClass", "mode", "digestLength",
        "maxKeySize", "handleState", "operationState", "numberOfKeys")]


OP_INFO_HEADER_BYTES = ctypes.sizeof(_GpOperationInfoMultipleHeader)
OP_INFO_KEY_BYTES = ctypes.sizeof(_GpOperationInfoKey)


def operation_info_capacity_slots(capacity: Any) -> int:
    """Abstract a byte capacity to keyInformation slots for one/two-key ops."""
    capacity = natural(capacity, "operationSize", OP_INFO_CAPACITY_MAX)
    if capacity < OP_INFO_HEADER_BYTES:
        return 0
    return (capacity - OP_INFO_HEADER_BYTES) // OP_INFO_KEY_BYTES


def operation_info_output_bytes(count: Any) -> int:
    """Concretize the model's required 0..2 keyInformation entries."""
    count = natural(count, "operation.numberOfKeys", 2)
    return OP_INFO_HEADER_BYTES + count * OP_INFO_KEY_BYTES


def operation_info_returned_slots(size: Any) -> int | None:
    """Convert a returned byte size only if it encodes a supported GP layout."""
    size = natural(size, "actual.operationSize", 0xFFFFFFFFFFFFFFFF)
    if size < OP_INFO_HEADER_BYTES or (size - OP_INFO_HEADER_BYTES) % OP_INFO_KEY_BYTES:
        return None
    count = (size - OP_INFO_HEADER_BYTES) // OP_INFO_KEY_BYTES
    return count if 0 <= count <= 2 else None


def natural(value: Any, name: str, maximum: int = 0xFFFFFFFF) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ModelError(f"{name} must be an integer between 0 and {maximum}")
    return value


def aes_key_hex(value: Any) -> str:
    """Validate the declared concrete AES input domain, preserving all bytes."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]+", value) or len(value) not in (32, 48, 64):
        raise ModelError("AES SECRET_VALUE must be 16, 24 or 32 explicitly supplied hex bytes")
    return bytes.fromhex(value).hex()


def digest_data_hex(value: Any) -> str:
    """Encode at most 64 exact input bytes; an empty chunk is representable."""
    if (not isinstance(value, str) or len(value) > 128 or len(value) % 2 or
            not re.fullmatch(r"[0-9a-fA-F]*", value)):
        raise ModelError("digest chunk must be 0..64 explicit hex bytes")
    return bytes.fromhex(value).hex()


def digest_data_term(value: Any) -> str:
    data = bytes.fromhex(digest_data_hex(value))
    return " ".join(f"data({byte})" for byte in data) if data else "nil"


def handle_slot(value: Any, name: str) -> int:
    if type(value) is not int or not -1 <= value < HANDLE_SLOTS:
        raise ModelError(f"{name} must be -1 or 0..{HANDLE_SLOTS - 1}")
    return value


def step_term(step: dict[str, Any]) -> str:
    """Encode a concrete transport step as a uniform, named Maude invocation.

    The op/slot wire IR is kept at the CA/TA boundary. It does not determine
    positional argument roles in the Maude call IR: inputs and bindings have
    separate containers and every field carries its GP parameter name.
    """
    op = step.get("op")
    slot = step.get("slot")
    handle_slot(slot, "handle slot")
    if "operation_size" in step and op != "op_info_multiple":
        raise ModelError("operation_size belongs only to GetOperationInfoMultiple")
    if "data_hex" in step and op not in ("digest_update", "digest_final"):
        raise ModelError("data_hex belongs only to DigestUpdate/DoFinal")
    if "hash_capacity" in step and op not in ("digest_final", "digest_extract"):
        raise ModelError("hash_capacity belongs only to digest output APIs")
    if "source_action" in step and (op != "populate" or step["source_action"] != "overwrite_release"):
        raise ModelError("source_action is only the Populate tester action overwrite_release")
    outputs = []
    result_slot = step.get("result_slot", -1)
    if type(result_slot) is not int or not -1 <= result_slot < HANDLE_SLOTS:
        raise ModelError("invalid result binding slot")
    if result_slot >= 0:
        if op not in ("alloc", "info", "restrict", "populate", "copy_attrs", "generate_key", "op_alloc", "op_set_key", "op_set_key2", "op_info_multiple", "digest_final", "digest_extract"):
            raise ModelError("void API has no result to bind")
        outputs.append(f'mbtOut("result", {result_slot})')
    if op == "alloc":
        if slot == -1:
            raise ModelError("allocation needs an output slot")
        object_type = natural(step.get("object_type"), "object_type")
        bits = natural(step.get("bits"), "bits")
        if object_type != AES_TYPE or bits not in (128, 192, 256):
            raise ModelError("this backend allocates AES containers of 128, 192 or 256 bits")
        api = "AllocateTransientObject"
        args = ['mbtArg("objectType", mbtType(typeAes))',
                f'mbtArg("maxObjectSize", mbtNat({bits}))']
        outputs.append(f'mbtOut("object", {slot})')
    elif op == "op_alloc":
        if slot == -1:
            raise ModelError("operation allocation needs an output slot")
        algorithm, mode = step.get("algorithm"), step.get("mode")
        if type(algorithm) is not int or algorithm not in ALGORITHMS:
            raise ModelError("operation algorithm must be AES-CBC-NOPAD, AES-XTS or SHA-256")
        if type(mode) is not int or mode not in MODES:
            raise ModelError("operation mode must be ENCRYPT, DECRYPT or DIGEST")
        bits = natural(step.get("bits"), "maxKeySize")
        if algorithm == 0x50000004:
            if mode != 5 or bits != 0:
                raise ModelError("SHA-256 digest requires mode DIGEST and maxKeySize 0")
        elif mode not in (0, 1) or bits not in (128, 192, 256):
            raise ModelError("AES cipher requires mode ENCRYPT/DECRYPT and 128, 192 or 256 bits")
        api = "allocOperation"
        args = [f'mbtArg("algorithm", mbtAlgorithm({ALGORITHMS[algorithm]}))',
                f'mbtArg("mode", mbtMode({MODES[mode]}))',
                f'mbtArg("maxKeySize", mbtNat({bits}))']
        outputs.append(f'mbtOut("operation", {slot})')
    elif op in ("op_set_key", "op_set_key2", "op_info", "op_info_multiple", "op_copy", "op_free", "op_reset", "digest_update", "digest_final", "digest_extract"):
        api = {"op_set_key": "SetOperationKey", "op_set_key2": "SetOperationKey2",
               "op_info": "GetOperationInfo", "op_info_multiple": "GetOperationInfoMultiple",
               "op_copy": "CopyOperation", "op_free": "FreeOperation",
               "op_reset": "resetOperation", "digest_update": "DigestUpdate",
               "digest_final": "DigestDoFinal", "digest_extract": "DigestExtract"}[op]
        args = [f'mbtArg("{"dstOperation" if op == "op_copy" else "operation"}", mbtRef({slot}))']
        if op == "op_info_multiple" and "operation_size" in step:
            slots = operation_info_capacity_slots(step["operation_size"])
            args.append(f'mbtArg("operationSize", mbtNat({slots}))')
        for field, parameter in {"op_set_key": (("key_slot", "key"),),
                                 "op_set_key2": (("key1_slot", "key1"), ("key2_slot", "key2")),
                                 "op_copy": (("src_slot", "srcOperation"),)}.get(op, ()):
            ref = handle_slot(step.get(field), field)
            args.append(f'mbtArg("{parameter}", mbtRef({ref}))')
        if op in ("digest_update", "digest_final"):
            args.append(f'mbtArg("chunk", mbtData({digest_data_term(step.get("data_hex"))}))')
        if op in ("digest_final", "digest_extract"):
            capacity = natural(step.get("hash_capacity"), "hashLen", 64)
            args.append(f'mbtArg("hashLen", mbtNat({capacity}))')
    elif op == "copy_attrs":
        api = "copyObjAttrs1"
        src_slot = handle_slot(step.get("src_slot"), "src_slot")
        args = [f'mbtArg("destObject", mbtRef({slot}))',
                f'mbtArg("srcObject", mbtRef({src_slot}))']
    elif op in ("info", "restrict", "reset", "free", "populate", "close_object", "generate_key", "get_attr"):
        api = {"info": "GetObjectInfo1", "restrict": "RestrictObjectUsage1",
               "reset": "ResetTransientObject", "free": "FreeTransientObject",
               "populate": "PopulateTransientObject", "close_object": "CloseObject",
               "generate_key": "GenerateKey", "get_attr": "GetObjectBufferAttribute"}[op]
        args = [f'mbtArg("object", mbtRef({slot}))']
        if op == "populate":
            key = bytes.fromhex(aes_key_hex(step.get("key_hex")))
            # Reuse the GP model's existing length/identity abstraction. The
            # pair (bit length, exact integer) preserves leading zero bytes;
            # no hash, truncation or key bytes enter the model's core syntax.
            args.append('mbtArg("attrs", mbtAttributes(attr(secretValue, '
                        f'sizedAttrVal({8 * len(key)}, {int.from_bytes(key, "big")}))))')
            if step.get("source_action") == "overwrite_release":
                # Tester-side action occurs after the GP call. The GP call
                # adapter deliberately ignores this named driver annotation.
                args.append('mbtArg("testerSourceAction", mbtNat(1))')
        if op == "get_attr":
            if step.get("attribute_id") != 0xC0000000:
                raise ModelError("toy GetObjectBufferAttribute supports TEE_ATTR_SECRET_VALUE")
            args.append('mbtArg("attributeID", mbtNat(3221225472))')
        if op == "generate_key":
            bits = natural(step.get("bits"), "keySize")
            args.append(f'mbtArg("keySize", mbtNat({bits}))')
            args.append('mbtArg("params", mbtAttributes((empty).Set{CryptoAttribute}))')
        if op == "restrict":
            if "usage_ref" in step:
                ref = natural(step["usage_ref"], "usage_ref", HANDLE_SLOTS - 1)
                args.append(f'mbtArg("objectUsage", mbtValueRef({ref}))')
            else:
                usage = natural(step.get("usage"), "usage", KNOWN_USAGE_MASK)
                atoms = [name for bit, name in enumerate(USAGE_ATOMS) if usage & (1 << bit)]
                mask = "(" + ", ".join(atoms) + ")" if atoms else "(empty).Set{Usage}"
                args.append(f'mbtArg("objectUsage", mbtUsages({mask}))')
    else:
        raise ModelError(f"unsupported operation: {op!r}")
    output_term = ' ; '.join(outputs) if outputs else 'mbtNoOutputs'
    return f"mbtInvoke({api}, mbtArgs({' ; '.join(args)}), mbtBind({output_term}))"


def steps_term(steps: list[dict[str, Any]]) -> str:
    result = "mbtNil"
    for step in reversed(steps):
        if not isinstance(step, dict):
            raise ModelError("each step must be an object")
        result = f"mbtNext({step_term(step)}, {result})"
    return result


def upstream_revision(source: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(source), "rev-parse", "HEAD"],
        text=True, capture_output=True, check=False,
    )
    if result.returncode:
        raise ModelError(f"cannot identify upstream model revision: {result.stderr.strip()}")
    return result.stdout.strip()


def prepare_model(root: Path) -> tuple[Path, dict[str, Any]]:
    source = root / "formal_model" / "tee-formal-spec"
    source_src = source / "src"
    if not (source_src / "main.maude").is_file():
        raise ModelError(f"missing GP model source under {source}")
    revision = upstream_revision(source)
    source_hashes = {
        str(path.relative_to(source)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(source_src.rglob("*.maude"))
    }
    diff = subprocess.run(
        ["git", "-C", str(source), "diff", "--", "src"],
        capture_output=True, check=True,
    ).stdout
    provenance = {
        "upstream_url": "https://github.com/postechsv/tee-formal-spec",
        "upstream_revision": revision,
        "gp_version": "1.3.1",
        "model_source_dir": str(source),
        "model_source_files_sha256": source_hashes,
        "model_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "model_has_local_src_changes": bool(diff),
        "driver_sha256": hashlib.sha256((root / "formal_model" / "driver" / "maude" / "toy-driver.maude").read_bytes()).hexdigest(),
        "known_usage_mask": KNOWN_USAGE_MASK,
        "semantics": "GP model source loaded directly from tee-formal-spec; local corrections documented in MODEL_CHANGES.md",
        "input_refinement": "AES SECRET_VALUE bytes map to existing sizedAttrVal(8*byte_length, exact_big_endian_integer); the pair preserves material identity including leading zeros",
        "query": "bounded reachability of completed observation traces; not a totality proof",
    }
    return source, provenance


def locate_maude(root: Path) -> str:
    configured = os.environ.get("MAUDE_BIN")
    if configured:
        binary = shutil.which(configured)
        if binary:
            return binary
        raise ModelError(f"MAUDE_BIN is not executable: {configured}")
    candidate = root / "formal_model" / "maude-bin" / "bin" / "maude"
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    found = shutil.which("maude")
    if found:
        return found
    raise ModelError("Maude was not found; set MAUDE_BIN or install formal_model/maude-bin/bin/maude")


class TermReader:
    """Read only the driver's constructor-only observation serialization."""

    def __init__(self, text: str):
        self.text = text
        self.offset = 0

    def whitespace(self) -> None:
        while self.offset < len(self.text) and self.text[self.offset].isspace():
            self.offset += 1

    def term(self) -> Any:
        self.whitespace()
        match = re.match(r"-?\d+|[A-Za-z][A-Za-z0-9-]*", self.text[self.offset:])
        if not match:
            raise ModelError(f"invalid model observation near {self.text[self.offset:self.offset + 100]!r}")
        word = match.group(0)
        self.offset += len(word)
        if word.lstrip("-").isdigit():
            return int(word)
        self.whitespace()
        if self.offset >= len(self.text) or self.text[self.offset] != "(":
            return word
        self.offset += 1
        arguments = []
        while True:
            arguments.append(self.term())
            self.whitespace()
            if self.offset >= len(self.text):
                raise ModelError("unterminated model observation")
            separator = self.text[self.offset]
            self.offset += 1
            if separator == ")":
                return word, tuple(arguments)
            if separator != ",":
                raise ModelError(f"unexpected model observation separator {separator!r}")


def observation_list(trace: Any) -> list[Any]:
    observations = []
    while trace != "mbtNoEvents":
        if not (isinstance(trace, tuple) and trace[0] == "mbtEvent" and len(trace[1]) == 2):
            raise ModelError(f"unrecognized trace constructor: {trace!r}")
        observation, trace = trace[1]
        observations.append(observation)
    observations.reverse()
    return observations


def result_code(symbol: Any) -> int | None:
    if symbol not in RETURN_CODES:
        raise ModelError(f"unsupported model return-code encoding: {symbol!r}")
    return RETURN_CODES[symbol]


def operation_symbols(algorithm: Any, opclass: Any, mode: Any) -> tuple[int, int, int]:
    """Serialize supported symbolic identifiers, without predicting API state."""
    reverse_algorithm = {symbol: number for number, symbol in ALGORITHMS.items()}
    reverse_mode = {symbol: number for number, symbol in MODES.items()}
    if algorithm not in reverse_algorithm or mode not in reverse_mode:
        raise ModelError("operation info is outside the declared algorithm domain")
    number = reverse_algorithm[algorithm]
    if number == 0x50000004 and opclass == "clsDigest" and mode == "modeDigest":
        return number, 5, 5
    if number in (0x10000110, 0x10000410) and opclass == "clsCipher" and mode in ("modeEncrypt", "modeDecrypt"):
        return number, 1, reverse_mode[mode]
    raise ModelError("operation class/mode is incompatible with the declared algorithm")


def operation_key_list(term: Any) -> list[dict[str, int]]:
    keys = []
    while term != "mbtNoKeyInfo":
        if not (isinstance(term, tuple) and term[0] == "mbtKeyInfo" and len(term[1]) == 3):
            raise ModelError("malformed operation key information")
        size, usage, term = term[1]
        keys.append({"keySize": natural(size, "keyInformation.keySize"),
                     "requiredKeyUsage": natural(usage, "keyInformation.requiredKeyUsage", KNOWN_USAGE_MASK)})
        if len(keys) > 2:
            raise ModelError("operation key information exceeds the declared two-key bound")
    return keys


def serialize_observation(step: dict[str, Any], observation: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "op": step["op"], "slot": step.get("slot", 0),
        "outcome": "return", "api_result": None, "outputs": {},
    }
    if observation == "mbtPanicked":
        out["outcome"] = "panic"
        return out
    if not isinstance(observation, tuple):
        raise ModelError(f"unsupported model observation: {observation!r}")
    constructor, fields = observation
    if constructor == "mbtOperationInfoMultipleShort" and len(fields) == 2 and step["op"] == "op_info_multiple":
        code, count = fields
        if result_code(code) != RETURN_CODES["errorShortBuffer"]:
            raise ModelError("short operation info observation requires SHORT_BUFFER")
        out["api_result"] = RETURN_CODES["errorShortBuffer"]
        out["outputs"] = {"operationSize": operation_info_output_bytes(count)}
        return out
    if constructor == "mbtDigestFinal" and len(fields) == 2 and step["op"] == "digest_final":
        code, length = fields
        out["api_result"] = result_code(code)
        if out["api_result"] not in (0, RETURN_CODES["errorShortBuffer"]):
            raise ModelError("digest length is defined only on success or SHORT_BUFFER")
        out["outputs"] = {"hashLen": natural(length, "digest.hashLen")}
        return out
    if constructor == "mbtDigestExtract" and len(fields) == 2 and step["op"] == "digest_extract":
        code, length = fields
        out["api_result"] = result_code(code)
        if out["api_result"] not in (0, RETURN_CODES["errorShortBuffer"]):
            raise ModelError("digest length is defined only on success or SHORT_BUFFER")
        out["outputs"] = {"hashLen": natural(length, "digest.hashLen")}
        return out
    if constructor == "mbtAttributeMaterial" and len(fields) == 3 and step["op"] == "get_attr":
        code, bits, material = fields
        if result_code(code) != 0 or bits not in (128, 192, 256):
            raise ModelError("supported attribute material requires successful AES-128/192/256 retrieval")
        value = natural(material, "attribute material", (1 << bits) - 1)
        out["api_result"] = 0
        out["outputs"] = {"attributeHex": value.to_bytes(bits // 8, "big").hex()}
        return out
    if constructor == "mbtReturned" and len(fields) == 1:
        out["api_result"] = result_code(fields[0])
        if step["op"] == "info" and out["api_result"] == 0:
            raise ModelError("successful info observation is missing its six metadata fields")
        if step["op"] == "op_info" or (step["op"] == "op_info_multiple" and out["api_result"] == 0):
            raise ModelError("successful operation info observation is missing its metadata")
        if step["op"] == "op_info_multiple" and out["api_result"] == RETURN_CODES["errorShortBuffer"]:
            raise ModelError("SHORT_BUFFER observation is missing required operationSize")
        if step["op"] in ("digest_final", "digest_extract") and out["api_result"] in (0, RETURN_CODES["errorShortBuffer"]):
            raise ModelError("digest output observation is missing hashLen")
        return out
    if constructor == "mbtInfoReturned" and len(fields) == 7 and step["op"] == "info":
        code, type_name, object_size, max_size, usage, data_size, data_position = fields
        if type_name != "typeAes":
            raise ModelError(f"unsupported model object type: {type_name!r}")
        out["api_result"] = result_code(code)
        if out["api_result"] != 0:
            raise ModelError("mbtInfoReturned must describe a successful info observation")
        out["outputs"] = {
            "objectType": AES_TYPE,
            "maxObjectSize": natural(max_size, "info.maxObjectSize"),
            "objectSize": natural(object_size, "info.objectSize"),
            "objectUsage": natural(usage, "info.objectUsage", KNOWN_USAGE_MASK),
            "dataSize": natural(data_size, "info.dataSize", 0xFFFFFFFFFFFFFFFF),
            "dataPosition": natural(data_position, "info.dataPosition", 0xFFFFFFFFFFFFFFFF),
        }
        return out
    if constructor == "mbtOperationInfo" and len(fields) == 9 and step["op"] == "op_info":
        code, algorithm, opclass, mode, digest, maximum, key_size, usage, flags = fields
        if result_code(code) is not None:
            raise ModelError("GetOperationInfo is a void API")
        algorithm, opclass, mode = operation_symbols(algorithm, opclass, mode)
        out["outputs"] = {
            "algorithm": algorithm, "operationClass": opclass, "mode": mode,
            "digestLength": natural(digest, "operation.digestLength"),
            "maxKeySize": natural(maximum, "operation.maxKeySize"),
            "keySize": natural(key_size, "operation.keySize"),
            "requiredKeyUsage": natural(usage, "operation.requiredKeyUsage", KNOWN_USAGE_MASK),
            "handleState": natural(flags, "operation.handleState", OPERATION_HANDLE_MASK),
        }
        return out
    if constructor == "mbtOperationInfoMultiple" and len(fields) == 10 and step["op"] == "op_info_multiple":
        code, algorithm, opclass, mode, digest, maximum, flags, state, count, keys = fields
        if result_code(code) != 0:
            raise ModelError("multiple operation metadata requires success")
        algorithm, opclass, mode = operation_symbols(algorithm, opclass, mode)
        reverse_state = {symbol: number for number, symbol in OPERATION_STATES.items()}
        if state not in reverse_state:
            raise ModelError("unsupported operation state")
        keys = operation_key_list(keys)
        if natural(count, "operation.numberOfKeys", 2) != len(keys):
            raise ModelError("operation key count does not match its observations")
        out["api_result"] = 0
        out["outputs"] = {
            "algorithm": algorithm, "operationClass": opclass, "mode": mode,
            "digestLength": natural(digest, "operation.digestLength"),
            "maxKeySize": natural(maximum, "operation.maxKeySize"),
            "handleState": natural(flags, "operation.handleState", OPERATION_HANDLE_MASK),
            "operationState": reverse_state[state], "numberOfKeys": count,
            "keyInformation": keys,
            "operationSize": operation_info_output_bytes(count),
        }
        return out
    raise ModelError(f"unsupported model observation: {observation!r}")


def validate_suite(suite: Any) -> list[dict[str, Any]]:
    if not isinstance(suite, dict) or not isinstance(suite.get("cases"), list):
        raise ModelError("suite must contain a cases array")
    cases = suite["cases"]
    identifiers = set()
    for case in cases:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str):
            raise ModelError("each case needs a string id")
        if case["id"] in identifiers:
            raise ModelError(f"duplicate case id: {case['id']}")
        identifiers.add(case["id"])
        if not isinstance(case.get("steps"), list):
            raise ModelError(f"case {case['id']} needs a steps array")
        if not 1 <= len(case["steps"]) <= 32:
            raise ModelError(f"case {case['id']} must contain 1..32 steps")
        steps_term(case["steps"])
    if not cases:
        raise ModelError("suite must contain at least one case")
    return cases


def normalize_environment(value: Any = None) -> dict[str, list[str]]:
    """Declare the environment this five-API backend can actually realize.

    A normal storage assumption is recorded, not a promise that host/QEMU cannot
    fail. Fault injection and persistent-storage backends are not implemented.
    """
    if value is None:
        return {"storage_status": ["normal"]}
    if not isinstance(value, dict) or set(value) != {"storage_status"}:
        raise ModelError("environment must contain only storage_status")
    statuses = value["storage_status"]
    if (not isinstance(statuses, list) or not statuses
            or any(not isinstance(status, str) for status in statuses)
            or len(statuses) != len(set(statuses))):
        raise ModelError("environment.storage_status must be a nonempty list of unique strings")
    if statuses != ["normal"]:
        raise ModelError("this backend supports only environment.storage_status=['normal']; fault injection is not implemented")
    return {"storage_status": ["normal"]}


def suite_fingerprint(suite: dict[str, Any]) -> str:
    payload = {"environment": normalize_environment(suite.get("environment")),
               "cases": [{"id": case["id"], "steps": case["steps"]}
                         for case in suite["cases"]]}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _text(value: str | bytes | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


class _SearchRunner:
    """Run isolated Maude queries and retain the limits and raw evidence.

    No solution at a finite rewrite depth is *never* an exhaustion proof.
    Solution-count-limited collections are caches, not closed-world oracles.
    """

    def __init__(self, root: Path, timeout: int, depth: int | None = None,
                 evidence_dir: Path | None = None):
        if type(timeout) is not int or timeout <= 0:
            raise ModelError("timeout must be a positive integer")
        if depth is not None and (type(depth) is not int or depth < 0):
            raise ModelError("depth must be a nonnegative integer or omitted")
        self.root = Path(root).resolve()
        self.model_root, self.provenance = prepare_model(self.root)
        self.maude = locate_maude(self.root)
        self.timeout = timeout
        self.depth = depth
        if evidence_dir is None:
            parent = self.root / "formal_model" / "results" / "model-runs"
            parent.mkdir(parents=True, exist_ok=True)
            self.evidence_dir = Path(tempfile.mkdtemp(prefix="oracle-", dir=parent))
        else:
            self.evidence_dir = Path(evidence_dir)
            self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.preamble = [
            f'load "{self.model_root / "src" / "main.maude"}"',
            f'load "{self.root / "formal_model" / "driver" / "maude" / "toy-driver.maude"}"',
            "set show command on .", "set print attribute off .", "set print color off .",
        ]
        self.counter = 0
        self.queries: list[dict[str, Any]] = []

    def search(self, label: str, steps: list[dict[str, Any]], pattern: str,
               limit: int, *, terminal: bool = False) -> dict[str, Any]:
        self.counter += 1
        safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)[:90]
        stem = self.evidence_dir / f"{self.counter:04d}-{safe_label}"
        bound = str(limit) if self.depth is None else f"{limit}, {self.depth}"
        arrow = "=>!" if terminal else "=>*"
        query = (f"search [{bound}] in MBT-TOY-DRIVER : "
                 f"mbtRun(mbtStart({steps_term(steps)})) {arrow} {pattern} .")
        command_file = stem.with_suffix(".maude")
        stdout_file = stem.with_suffix(".stdout.log")
        stderr_file = stem.with_suffix(".stderr.log")
        command_file.write_text("\n".join([*self.preamble, query, "quit"]) + "\n")
        timed_out = False
        try:
            process = subprocess.run(
                [self.maude, "-no-banner", "-no-advise", "-no-wrap", "-batch", str(command_file)],
                cwd=self.model_root, env={**os.environ, "PWD": str(self.model_root)},
                text=True, capture_output=True, timeout=self.timeout, check=False,
            )
            stdout, stderr, exit_code = process.stdout, process.stderr, process.returncode
        except subprocess.TimeoutExpired as error:
            stdout, stderr, exit_code = _text(error.stdout), _text(error.stderr), None
            timed_out = True
        stdout_file.write_text(stdout)
        stderr_file.write_text(stderr)
        diagnostics = re.findall(r"(?m)^(?:Warning|Error):.*$", stderr + "\n" + stdout)
        if (exit_code not in (None, 0)) or diagnostics:
            raise ModelError(f"Maude query failed: {diagnostics[0] if diagnostics else exit_code}; see {command_file}")
        solutions = len(re.findall(r"(?m)^Solution\s+\d+\b", stdout))
        exhausted = (not timed_out and self.depth is None
                     and bool(re.search(r"(?m)^No (?:more solutions|solution)\.\s*$", stdout)))
        metadata = {"query": query, "command_file": str(command_file),
                    "stdout_file": str(stdout_file), "stderr_file": str(stderr_file),
                    "max_solutions": limit, "rewrite_depth": self.depth,
                    "timeout_seconds": self.timeout, "timed_out": timed_out,
                    "solutions_found": solutions, "exhausted": exhausted}
        if timed_out:
            metadata["termination"] = "timeout"
        elif self.depth is not None:
            metadata["termination"] = "rewrite_depth_limited"
        elif exhausted:
            metadata["termination"] = "exhausted"
        elif solutions >= limit:
            metadata["termination"] = "solution_limit"
        else:
            raise ModelError(f"Maude did not report an interpretable search termination; see {stdout_file}")
        self.queries.append(metadata)
        (self.evidence_dir / "queries.json").write_text(json.dumps(self.queries, indent=2) + "\n")
        return {**metadata, "stdout": stdout}

    def audit(self, case_id: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
        result = self.search(f"{case_id}-model-gap", steps,
                             "mbtRun(CFG:Configuration)", 1, terminal=True)
        return {key: value for key, value in result.items() if key != "stdout"} | {
            "status": ("model_gap" if result["solutions_found"] else
                       "verified" if result["exhausted"] else "unknown")}

    def collect(self, case_id: str, steps: list[dict[str, Any]],
                max_traces: int) -> dict[str, Any]:
        result = self.search(f"{case_id}-collect", steps, "mbtTrace(TR:MbtTrace)", max_traces + 1)
        traces = []
        signatures = set()
        invalid = None
        for match in re.finditer(r"(?m)^TR:MbtTrace\s*-->\s*", result["stdout"]):
            try:
                observations = observation_list(TermReader(result["stdout"][match.end():]).term())
                if not observations or len(observations) > len(steps):
                    raise ModelError("completed model trace has an invalid observation count")
                trace = [serialize_observation(step, observation)
                         for step, observation in zip(steps, observations)]
                if len(trace) < len(steps) and trace[-1]["outcome"] != "panic":
                    raise ModelError("completed model trace was truncated without panic")
                signature = json.dumps(trace, sort_keys=True, separators=(",", ":"))
                if signature not in signatures:
                    signatures.add(signature)
                    traces.append(trace)
            except ModelError as error:
                if result["timed_out"]:
                    # A timeout may interrupt the final constructor in stdout.
                    break
                invalid = str(error)
                break
        sample_truncated = len(traces) > max_traces
        traces = traces[:max_traces]
        audit = self.audit(case_id, steps) if result["exhausted"] and not invalid else {
            "status": "unknown", "reason": "collection_not_exhausted" if not invalid else invalid}
        complete = (result["exhausted"] and not sample_truncated and not invalid
                    and audit["status"] == "verified" and bool(traces))
        exploration = {key: value for key, value in result.items() if key != "stdout"}
        exploration.update({"max_traces": max_traces, "sample_truncated": sample_truncated,
                            "distinct_observed_traces": len(signatures), "model_gap_audit": audit})
        if invalid:
            exploration["error"] = invalid
        if result["exhausted"] and not traces:
            exploration["reason"] = "no_completed_model_trace"
        return {"id": case_id, "allowed_traces": traces, "complete": complete,
                "observational_determinism": ("nondeterministic" if len(traces) > 1 else
                                               "deterministic" if complete else "unknown"),
                "exploration": exploration}


def _result_symbol(code: Any) -> str:
    for symbol, value in RETURN_CODES.items():
        if type(code) is type(value) and code == value:
            return symbol
    raise ModelError(f"actual return code {code!r} is not encodable by this backend")


def observation_term(observation: dict[str, Any]) -> str:
    """Encode the same defined-field abstraction as serialize_observation."""
    if observation.get("outcome") == "panic":
        return "mbtPanicked"
    if observation.get("outcome") != "return":
        raise ModelError("only return/panic observations can be serialized")
    symbol = _result_symbol(observation.get("api_result"))
    if observation.get("op") == "get_attr" and observation.get("api_result") == 0:
        value = observation.get("outputs", {}).get("attributeHex")
        key = bytes.fromhex(aes_key_hex(value))
        return f"mbtAttributeMaterial({symbol}, {len(key) * 8}, {int.from_bytes(key, 'big')})"
    if observation.get("op") in ("digest_final", "digest_extract") and observation.get("api_result") in (0, RETURN_CODES["errorShortBuffer"]):
        length = natural(observation.get("outputs", {}).get("hashLen"),
                         "actual.hashLen")
        constructor = "mbtDigestExtract" if observation["op"] == "digest_extract" else "mbtDigestFinal"
        return f"{constructor}({symbol}, {length})"
    if (observation.get("op") == "op_info_multiple"
            and observation.get("api_result") == RETURN_CODES["errorShortBuffer"]):
        size = natural(observation.get("outputs", {}).get("operationSize"),
                       "actual.operationSize", 0xFFFFFFFFFFFFFFFF)
        slots = operation_info_returned_slots(size)
        if slots is None:
            return f"mbtInvalidOperationInfoSize({size})"
        return f"mbtOperationInfoMultipleShort({symbol}, {slots})"
    if observation.get("op") == "info" and observation.get("api_result") == 0:
        output = observation.get("outputs", {})
        if output.get("objectType") != AES_TYPE:
            raise ModelError("actual object type is not encodable by this backend")
        values = [natural(output.get(field), f"actual.{field}", 0xFFFFFFFFFFFFFFFF)
                  for field in ("objectSize", "maxObjectSize", "objectUsage", "dataSize", "dataPosition")]
        values[2] &= KNOWN_USAGE_MASK
        return f"mbtInfoReturned({symbol}, typeAes, {', '.join(map(str, values))})"
    if observation.get("op") in {"op_info", "op_info_multiple"}:
        multiple = observation["op"] == "op_info_multiple"
        expected = 0 if multiple else None
        if observation.get("api_result") != expected:
            if not multiple:
                raise ModelError("GetOperationInfo is void")
            return f"mbtReturned({symbol})"
        output = observation.get("outputs", {})
        algorithm, opclass, mode = output.get("algorithm"), output.get("operationClass"), output.get("mode")
        if (type(algorithm) is not int or algorithm not in ALGORITHMS
                or type(opclass) is not int or type(mode) is not int or mode not in MODES):
            raise ModelError("actual operation identifiers are not encodable")
        if ((algorithm == 0x50000004 and (opclass != 5 or mode != 5)) or
                (algorithm != 0x50000004 and (opclass != 1 or mode not in (0, 1)))):
            raise ModelError("actual operation class/mode is incompatible with algorithm")
        digest = natural(output.get("digestLength"), "actual.digestLength")
        maximum = natural(output.get("maxKeySize"), "actual.maxKeySize")
        flags = natural(output.get("handleState"), "actual.handleState") & OPERATION_HANDLE_MASK
        opclass_symbol = "clsDigest" if opclass == 5 else "clsCipher"
        prefix = f"{symbol}, {ALGORITHMS[algorithm]}, {opclass_symbol}, {MODES[mode]}, {digest}, {maximum}"
        if not multiple:
            # The normalized public projection omits the unspecified
            # unkeyed single-key cipher size. Use the model's empty-key
            # representative only to encode a membership query.
            unkeyed_cbc = algorithm == 0x10000110 and not flags & 0x00040000
            size = natural(output.get("keySize", 0 if unkeyed_cbc else None),
                           "actual.keySize")
            usage = natural(output.get("requiredKeyUsage"), "actual.requiredKeyUsage") & KNOWN_USAGE_MASK
            return f"mbtOperationInfo({prefix}, {size}, {usage}, {flags})"
        state = output.get("operationState")
        if type(state) is not int or state not in OPERATION_STATES:
            raise ModelError("actual operation state is not encodable")
        count = natural(output.get("numberOfKeys"), "actual.numberOfKeys", 2)
        operation_size = natural(output.get("operationSize"), "actual.operationSize",
                                 0xFFFFFFFFFFFFFFFF)
        if operation_size != operation_info_output_bytes(count):
            return f"mbtInvalidOperationInfoSize({operation_size})"
        keys = output.get("keyInformation")
        if not isinstance(keys, list) or len(keys) != count:
            raise ModelError("actual key information count mismatch")
        result = "mbtNoKeyInfo"
        for key in reversed(keys):
            if not isinstance(key, dict):
                raise ModelError("actual key information must be an object")
            size = natural(key.get("keySize"), "actual.keyInformation.keySize")
            usage = natural(key.get("requiredKeyUsage"), "actual.keyInformation.requiredKeyUsage") & KNOWN_USAGE_MASK
            result = f"mbtKeyInfo({size}, {usage}, {result})"
        return f"mbtOperationInfoMultiple({prefix}, {flags}, {OPERATION_STATES[state]}, {count}, {result})"
    return f"mbtReturned({symbol})"


def trace_term(observations: list[dict[str, Any]]) -> str:
    trace = "mbtNoEvents"
    for observation in observations:
        trace = f"mbtEvent({observation_term(observation)}, {trace})"
    return trace


def _diagnose_from_traces(observations: list[dict[str, Any]],
                          traces: list[list[dict[str, Any]]], complete: bool) -> dict[str, Any] | None:
    compatible = traces
    for index in range(len(observations) + 1):
        allowed = []
        seen = set()
        for trace in compatible:
            if index < len(trace):
                item = trace[index]
                signature = json.dumps(item, sort_keys=True)
                if signature not in seen:
                    seen.add(signature)
                    allowed.append(item)
        if index == len(observations):
            if not any(len(trace) == index for trace in compatible):
                return {"step": index, "field": "trace_length", "actual": "<end>",
                        "allowed_observations": allowed, "complete": complete}
            return None
        following = [trace for trace in compatible
                     if index < len(trace) and trace[index] == observations[index]]
        if not following:
            return {"step": index, "actual": observations[index],
                    "allowed_observations": allowed, "complete": complete}
        compatible = following
    return None


class AllowedTraceOracle:
    """Membership queries over a whole actual trace, with conditional diagnosis."""

    def __init__(self, root: Path, suite: dict[str, Any], expected: dict[str, Any],
                 timeout: int = 180, depth: int | None = None,
                 evidence_dir: Path | None = None):
        validate_suite(suite)
        environment = normalize_environment(suite.get("environment"))
        if expected.get("environment", environment) != environment:
            raise ModelError("oracle environment disagrees with the suite")
        self.suite = suite
        self.expected = {case["id"]: case for case in expected.get("cases", [])}
        self.runner = _SearchRunner(Path(root), timeout, depth, evidence_dir)
        provenance = expected.get("provenance", {})
        for key in ("model_source_files_sha256", "driver_sha256"):
            if key in provenance and provenance[key] != self.runner.provenance.get(key):
                raise ModelError(f"oracle source changed since expected traces were collected: {key}")
        if "suite_sha256" in provenance and provenance["suite_sha256"] != suite_fingerprint(suite):
            raise ModelError("oracle expected traces belong to different suite inputs")

    def _membership(self, case_id: str, steps: list[dict[str, Any]],
                    observations: list[dict[str, Any]]) -> dict[str, Any]:
        try:
            term = trace_term(observations)
        except ModelError as error:
            return {"status": "inconclusive", "reason": "observation_not_encodable", "detail": str(error)}
        result = self.runner.search(f"{case_id}-membership", steps, f"mbtTrace({term})", 1)
        evidence = {key: value for key, value in result.items() if key != "stdout"}
        if result["solutions_found"]:
            return {"status": "pass", "reason": "matching_model_path", "evidence": evidence}
        if not result["exhausted"]:
            return {"status": "inconclusive", "reason": result["termination"], "evidence": evidence}
        audit = self.runner.audit(case_id, steps)
        evidence["model_gap_audit"] = audit
        if audit["status"] != "verified":
            return {"status": "inconclusive", "reason": "model_gap" if audit["status"] == "model_gap" else "model_gap_audit_incomplete",
                    "evidence": evidence}
        return {"status": "fail", "reason": "no_matching_model_path", "evidence": evidence}

    def check_case(self, case_id: str, steps: list[dict[str, Any]],
                   observations: list[dict[str, Any]]) -> dict[str, Any]:
        try:
            cached = self.expected.get(case_id, {})
            if observations in cached.get("allowed_traces", []):
                return {"status": "pass", "reason": "cached_matching_model_path",
                        "evidence": cached.get("exploration", {})}
            if cached.get("complete") and cached.get("allowed_traces"):
                return {"status": "fail", "reason": "absent_from_complete_allowed_set",
                        "evidence": cached.get("exploration", {}),
                        "first_divergence": self.diagnose_case(case_id, steps, observations)}
            result = self._membership(case_id, steps, observations)
            if result["status"] == "fail":
                result["first_divergence"] = self.diagnose_case(case_id, steps, observations)
            return result
        except (ModelError, OSError) as error:
            return {"status": "inconclusive", "reason": "oracle_error", "detail": str(error)}

    def diagnose_case(self, case_id: str, steps: list[dict[str, Any]],
                      observations: list[dict[str, Any]]) -> dict[str, Any] | None:
        cached = self.expected.get(case_id, {})
        if cached.get("complete"):
            return _diagnose_from_traces(observations, cached.get("allowed_traces", []), True)
        for length in range(1, len(observations) + 1):
            prefix_steps, prefix = steps[:length], observations[:length]
            membership = self._membership(f"{case_id}-prefix-{length}", prefix_steps, prefix)
            if membership["status"] == "inconclusive":
                return {"step": None, "complete": False, "reason": "prefix_membership_inconclusive",
                        "evidence": membership}
            if membership["status"] == "fail":
                collection = self.runner.collect(f"{case_id}-prefix-{length}", prefix_steps, 64)
                compatible = [trace for trace in collection["allowed_traces"]
                              if trace[:length - 1] == prefix[:length - 1]]
                allowed = []
                for trace in compatible:
                    if len(trace) >= length and trace[-1] not in allowed:
                        allowed.append(trace[-1])
                return {"step": length - 1, "actual": prefix[-1],
                        "allowed_observations": allowed, "complete": collection["complete"],
                        "evidence": membership, "exploration": collection["exploration"]}
        return {"step": len(observations), "field": "trace_length", "complete": False,
                "reason": "full_trace_mismatch_after_matching_prefixes"}


def run_model(root: Path, suite: Any, timeout: int, max_traces: int = 64,
              depth: int | None = None, evidence_dir: Path | None = None) -> dict[str, Any]:
    cases = validate_suite(suite)
    environment = normalize_environment(suite.get("environment"))
    if type(max_traces) is not int or max_traces < 1:
        raise ModelError("max_traces must be a positive integer")
    runner = _SearchRunner(Path(root), timeout, depth, evidence_dir)
    expected_cases = [runner.collect(case["id"], case["steps"], max_traces) for case in cases]
    provenance = {**runner.provenance, "maude_binary": runner.maude,
                  "suite_sha256": suite_fingerprint(suite), "evidence_dir": str(runner.evidence_dir),
                  "oracle": "whole_trace_membership", "query": "allowed completed observation traces; depth-limited absence is inconclusive"}
    return {"schema_version": 2, "oracle": "allowed_observation_traces",
            "environment": environment, "provenance": provenance, "cases": expected_cases}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--suite", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--max-traces", type=int, default=64,
                        help="maximum cached distinct observation traces per case")
    parser.add_argument("--depth", type=int,
                        help="optional rewrite-depth limit; absence under this limit is inconclusive")
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args()
    try:
        suite = json.loads(args.suite.read_text(encoding="utf-8"))
        expected = run_model(args.root.resolve(), suite, args.timeout, args.max_traces,
                             args.depth, args.evidence_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    except (ModelError, OSError, ValueError) as error:
        print(f"model_adapter: {error}", file=sys.stderr)
        return 1
    complete = sum(case["complete"] for case in expected["cases"])
    print(f"Maude collected allowed observations for {len(expected['cases'])} cases "
          f"({complete} complete) -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
