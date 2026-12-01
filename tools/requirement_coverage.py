#!/usr/bin/env python3
"""Conservative GP source-case coverage from captured MBT run evidence.

The requirement catalog is an accounting denominator, never a generation goal.
An API call or a passing whole-trace oracle does not by itself discharge a
source case. Existing requirement_assessment entries supply scoped evidence;
the optional reviewed manifest supplies case-specific complete assessments.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


SEMANTIC_FIELDS = ("kind", "source", "precondition", "input_condition", "observe",
                   "expect", "goal_template", "notes")
SECURITY_ERROR = 0xFFFF000F
SHORT_BUFFER_ERROR = 0xFFFF0010
AES_XTS = 0x10000410
AES_CBC_NOPAD = 0x10000110
AES_OBJECT = 0xA0000010


class OperationInfoHeader(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in
                ("algorithm", "operationClass", "mode", "digestLength",
                 "maxKeySize", "handleState", "operationState", "numberOfKeys")]


class OperationInfoKey(ctypes.Structure):
    _fields_ = [("keySize", ctypes.c_uint32),
                ("requiredKeyUsage", ctypes.c_uint32)]


def read_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def case_digest(case: dict[str, Any]) -> str:
    payload = {field: case[field] for field in SEMANTIC_FIELDS}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def catalog_cases(catalog: dict[str, Any], mapping: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index reviewed GP cards without loading the retired normalized catalog."""
    if (catalog.get("schema_version") != 1 or catalog.get("gp_version") != "1.3.1"
            or mapping.get("schema_version") != 1):
        raise ValueError("GP card catalog/source mapping schema mismatch")
    cards = catalog.get("cards")
    records = mapping.get("records")
    if not isinstance(cards, list) or not isinstance(records, list):
        raise ValueError("GP card catalog or source mapping is malformed")
    by_id = {}
    for card in cards:
        if not isinstance(card, dict) or not isinstance(card.get("id"), str):
            raise ValueError("malformed GP requirement card")
        if card["id"] in by_id:
            raise ValueError(f"duplicate GP requirement card: {card['id']}")
        by_id[card["id"]] = card
    source_records = {}
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("source_id"), str):
            raise ValueError("malformed source-card mapping record")
        if record["source_id"] in source_records:
            raise ValueError(f"duplicate source-card mapping: {record['source_id']}")
        source_records[record["source_id"]] = record
    if len(source_records) != 953:
        raise ValueError(f"source-card mapping has {len(source_records)} records, expected 953")
    cases = {}
    for source_id, card in by_id.items():
        record = source_records.get(source_id)
        if (not isinstance(record, dict) or record.get("card_id") != source_id
                or record.get("collection") != "cards"
                or not isinstance(record.get("instance_id"), str)
                or not isinstance(record.get("template_ref"), str)):
            raise ValueError(f"source-card mapping mismatch: {source_id}")
        legacy = record.get("legacy_semantic_record")
        if (not isinstance(legacy, dict) or case_digest(legacy) != record.get("legacy_semantic_sha256")
                or digest_card(card) != record.get("card_semantic_sha256")):
            raise ValueError(f"reviewed semantic fingerprint mismatch: {source_id}")
        cases[source_id] = {
            "case": card,
            "api": card["function"],
            "instance_id": record["instance_id"],
            "template": record["template_ref"],
            "legacy_semantic_record": legacy,
            "legacy_semantic_sha256": record["legacy_semantic_sha256"],
        }
    claimed = catalog.get("summary", {}).get("obligation_cards")
    if len(cases) != claimed or len(cases) != 927:
        raise ValueError(f"catalog contains {len(cases)} cases, summary says {claimed}")
    return cases


def digest_card(card: dict[str, Any]) -> str:
    encoded = json.dumps(card, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def valid_run(summary: dict[str, Any]) -> bool:
    return (summary.get("synthetic") is False
            and summary.get("capture_status") == "ok"
            and str(summary.get("oracle", "")).startswith("whole_observation_trace_membership")
            and not summary.get("global_errors"))


def existing_assessments(runs: Path, catalog: dict[str, dict[str, Any]],
                         exclude_prefix: str) -> tuple[list[dict], dict]:
    evidence = []
    stats = Counter()
    for path in sorted(runs.glob("*/summary.json")):
        stats["summary_files"] += 1
        if exclude_prefix and path.parent.name.startswith(exclude_prefix):
            stats["excluded_runs"] += 1
            continue
        try:
            summary = read_json(path)
        except (OSError, ValueError):
            stats["invalid_summary_files"] += 1
            continue
        if not valid_run(summary):
            stats["nonqualifying_runs"] += 1
            continue
        stats["qualifying_runs"] += 1
        for result in summary.get("cases", []):
            assessment = result.get("requirement_assessment")
            if not isinstance(assessment, dict):
                continue
            source_id = assessment.get("source_case_id")
            if source_id not in catalog:
                stats["out_of_catalog_assessments"] += 1
                continue
            source = catalog[source_id]
            if (assessment.get("api") != source["api"]
                    or assessment.get("instance_id") != source["instance_id"]
                    or assessment.get("template") != source["template"]):
                stats["mismatched_assessments"] += 1
                continue
            if assessment.get("applicability") != "established" or assessment.get("exercise") != "achieved":
                stats["not_established_or_exercised"] += 1
                continue
            membership = result.get("membership", {})
            if membership.get("status") not in {"pass", "fail"}:
                stats["incomplete_oracle"] += 1
                continue
            if assessment.get("status") not in {"pass", "fail"}:
                stats["incomplete_assessment"] += 1
                continue
            scope = assessment.get("scope") or {}
            unbound = assessment.get("unbound_clauses") or []
            complete = (assessment.get("binding_status") in {"complete_binding", "full_binding"}
                        and scope.get("source_case_coverage") == "complete"
                        and not unbound)
            classification = ("assessed_pass" if assessment["status"] == "pass" else "assessed_fail") if complete else "partial"
            evidence.append({"source_case_id": source_id, "status": classification,
                             "assessment_result": assessment["status"],
                             "run": path.parent.name, "case_id": result.get("id"),
                             "summary_path": str(path),
                             "scope": scope.get("source_case_coverage"),
                             "unbound_clauses": unbound,
                             "origin": "existing_requirement_assessment"})
            stats["accepted_assessments"] += 1
    return evidence, dict(stats)


def checked_files(run_dir: Path, summary: dict[str, Any]) -> tuple[dict, list[dict]]:
    paths = {"suite": run_dir / "input" / "suite.json", "actual": run_dir / "actual.jsonl"}
    for kind, path in paths.items():
        attested = summary.get("inputs", {}).get(kind, {}).get("sha256")
        if not attested or digest(path) != attested:
            raise ValueError(f"{run_dir}: {kind} hash does not match run summary")
    suite = read_json(paths["suite"])
    actual = [json.loads(line) for line in paths["actual"].read_text(encoding="utf-8").splitlines() if line]
    return suite, actual


def same_key_pair(steps: list[dict], observations: list[dict]) -> tuple[bool, bool, str]:
    """Check precisely the GP same-object SetOperationKey2 source-case fixture.

    The verdict is a requirement verdict and does not depend on the MBT
    conformance verdict. A captured wrong result is still assessed coverage.
    """
    if len(steps) != 4 or len(observations) != 4:
        return False, False, "fixture must have exactly four captured API calls"
    obs_by_step = {row.get("step"): row for row in observations}
    if set(obs_by_step) != set(range(len(steps))):
        return False, False, "noncontiguous or duplicate observation steps"
    target = steps[3]
    key = target.get("key1_slot")
    operation = target.get("slot")
    if (target.get("op") != "op_set_key2" or not isinstance(key, int) or key < 0
            or key != target.get("key2_slot") or not isinstance(operation, int)
            or operation < 0 or operation == key):
        return False, False, "target is not the same-object two-key call"
    prefix = steps[:3]
    if Counter(step.get("op") for step in prefix) != Counter({"op_alloc": 1, "alloc": 1, "populate": 1}):
        return False, False, "fixture includes state-changing calls outside the canonical prefix"
    op_index = next(i for i, s in enumerate(prefix) if s["op"] == "op_alloc")
    alloc_index = next(i for i, s in enumerate(prefix) if s["op"] == "alloc")
    populate_index = next(i for i, s in enumerate(prefix) if s["op"] == "populate")
    op_step, alloc_step, populate_step = prefix[op_index], prefix[alloc_index], prefix[populate_index]
    if (op_step.get("slot") != operation or op_step.get("algorithm") != AES_XTS
            or op_step.get("mode") not in (0, 1) or op_step.get("bits") != 256
            or alloc_step.get("slot") != key or alloc_step.get("object_type") != AES_OBJECT
            or alloc_step.get("bits") != 128 or populate_index < alloc_index
            or populate_step.get("slot") != key
            or not isinstance(populate_step.get("key_hex"), str)
            or len(populate_step["key_hex"]) != 32):
        return False, False, "operation or key fixture is not compatible and initialized"
    for index in range(3):
        if (obs_by_step[index].get("op") != steps[index]["op"]
                or obs_by_step[index].get("outcome") != "return"
                or obs_by_step[index].get("api_result") != 0):
            return False, False, "fixture prerequisite did not succeed"
    observed = obs_by_step[3]
    if observed.get("op") != "op_set_key2":
        return False, False, "target observation operation differs from suite"
    if observed.get("outcome") != "return":
        return True, False, f"observed {observed.get('outcome')} rather than a return"
    return True, observed.get("api_result") == SECURITY_ERROR, f"observed result {observed.get('api_result')}"


def free_operation_null(steps: list[dict], observations: list[dict]) -> tuple[bool, bool, str]:
    """Check a NULL free and public operation-state frame, not hidden state."""
    if len(steps) != 4 or len(observations) != 4:
        return False, False, "fixture must have exactly four captured API calls"
    obs_by_step = {row.get("step"): row for row in observations}
    if set(obs_by_step) != set(range(4)):
        return False, False, "noncontiguous or duplicate observation steps"
    if [s.get("op") for s in steps] != ["op_alloc", "op_info", "op_free", "op_info"]:
        return False, False, "fixture is not allocation, info, NULL free, info"
    operation = steps[0].get("slot")
    if (not isinstance(operation, int) or operation < 0
            or steps[1].get("slot") != operation or steps[2].get("slot") != -1
            or steps[3].get("slot") != operation):
        return False, False, "handle fixture is not live operation plus NULL free"
    for index in range(4):
        if obs_by_step[index].get("op") != steps[index]["op"]:
            return False, False, "observation operation differs from suite"
    if (obs_by_step[0].get("outcome") != "return"
            or obs_by_step[0].get("api_result") != 0
            or obs_by_step[1].get("outcome") != "return"
            or not isinstance(obs_by_step[1].get("outputs"), dict)):
        return False, False, "operation allocation or initial info failed"
    null_free = obs_by_step[2]
    after = obs_by_step[3]
    met = (null_free.get("outcome") == "return" and null_free.get("api_result") is None
           and null_free.get("invoke_result") == 0
           and after.get("outcome") == "return"
           and after.get("outputs") == obs_by_step[1]["outputs"])
    return True, met, "NULL free return and public operation information before/after checked"


def copy_attrs_panic(steps: list[dict], observations: list[dict],
                     initialized_destination: bool) -> tuple[bool, bool, str]:
    """Check one isolated invalid-state CopyObjectAttributes1 call."""
    sequence = (["alloc", "alloc", "populate", "populate", "copy_attrs"]
                if initialized_destination else ["alloc", "alloc", "copy_attrs"])
    if len(steps) != len(sequence) or len(observations) != len(sequence):
        return False, False, "fixture or capture has an unexpected number of calls"
    if [s.get("op") for s in steps] != sequence:
        return False, False, "fixture has calls outside the isolated invalid-state case"
    obs = {row.get("step"): row for row in observations}
    if set(obs) != set(range(len(sequence))):
        return False, False, "noncontiguous or duplicate observation steps"
    if (steps[0].get("slot") != 0 or steps[1].get("slot") != 1
            or steps[0].get("object_type") != AES_OBJECT
            or steps[1].get("object_type") != AES_OBJECT
            or steps[0].get("bits") != 128 or steps[1].get("bits") != 128
            or steps[-1].get("slot") != 0 or steps[-1].get("src_slot") != 1):
        return False, False, "source/destination object fixture is incompatible"
    if initialized_destination:
        if (steps[2].get("slot") != 0 or steps[3].get("slot") != 1
                or any(not isinstance(steps[i].get("key_hex"), str)
                       or len(steps[i]["key_hex"]) != 32 for i in (2, 3))):
            return False, False, "both objects must be initialized before the copy"
    for index in range(len(sequence) - 1):
        if (obs[index].get("op") != sequence[index]
                or obs[index].get("outcome") != "return"
                or obs[index].get("api_result") != 0):
            return False, False, "fixture prerequisite did not succeed"
    target = obs[len(sequence) - 1]
    if target.get("op") != "copy_attrs":
        return False, False, "target observation operation differs from suite"
    return True, target.get("outcome") == "panic", f"observed {target.get('outcome')}"


def copy_attrs_source_uninitialized(steps: list[dict], observations: list[dict]) -> tuple[bool, bool, str]:
    return copy_attrs_panic(steps, observations, False)


def copy_attrs_destination_initialized(steps: list[dict], observations: list[dict]) -> tuple[bool, bool, str]:
    return copy_attrs_panic(steps, observations, True)


def copy_attrs_aes_usage_relation(steps: list[dict], observations: list[dict]) -> tuple[bool, bool, str]:
    """Check the public AES copy/usage projection; key bytes remain unobserved."""
    sequence = ["alloc", "alloc", "restrict", "populate", "info", "info", "copy_attrs", "info"]
    if len(steps) != 8 or len(observations) != 8:
        return False, False, "fixture must have exactly eight captured API calls"
    if [s.get("op") for s in steps] != sequence:
        return False, False, "fixture is not the reviewed copy/usage sequence"
    obs = {row.get("step"): row for row in observations}
    if set(obs) != set(range(8)):
        return False, False, "noncontiguous or duplicate observation steps"
    if (steps[0].get("slot") != 0 or steps[1].get("slot") != 1
            or any(steps[i].get("object_type") != AES_OBJECT or steps[i].get("bits") != 128 for i in (0, 1))
            or steps[2].get("slot") != 1 or steps[2].get("usage") != 2
            or steps[3].get("slot") != 1
            or not isinstance(steps[3].get("key_hex"), str) or len(steps[3]["key_hex"]) != 32
            or steps[4].get("slot") != 1 or steps[5].get("slot") != 0
            or steps[6].get("slot") != 0 or steps[6].get("src_slot") != 1
            or steps[7].get("slot") != 0):
        return False, False, "source/destination and usage fixture mismatch"
    for index in range(6):
        if (obs[index].get("op") != sequence[index]
                or obs[index].get("outcome") != "return"
                or obs[index].get("api_result") != 0):
            return False, False, "fixture prerequisite did not succeed"
    source = obs[4].get("outputs")
    before = obs[5].get("outputs")
    after = obs[7].get("outputs")
    if (not all(isinstance(x, dict) for x in (source, before, after))
            or not all(isinstance(x.get("objectUsage"), int)
                       and isinstance(x.get("objectSize"), int)
                       and isinstance(x.get("handleFlags"), int)
                       for x in (source, before, after))
            or not (source["handleFlags"] & 0x20000)
            or (before["handleFlags"] & 0x20000)):
        return False, False, "required initialized source/uninitialized destination not established"
    copy = obs[6]
    if copy.get("op") != "copy_attrs" or obs[7].get("op") != "info":
        return False, False, "copy or after-observation operation differs from suite"
    met = (copy.get("outcome") == "return" and copy.get("api_result") == 0
           and obs[7].get("outcome") == "return" and obs[7].get("api_result") == 0
           and after["objectUsage"] == (before["objectUsage"] & source["objectUsage"])
           and after["objectSize"] == source["objectSize"]
           and bool(after["handleFlags"] & 0x20000))
    return True, met, "copy result, usage intersection, size and initialized flag checked; attribute bytes not observed"


def operation_info_short_cbc(steps: list[dict], observations: list[dict]) -> tuple[bool, bool, str]:
    """Assess one-key CBC short-buffer return and required [outbuf] size.

    The required byte count comes from the GP public C structure layout, not
    from OP-TEE's returned size or the Maude model's expected observation.
    """
    sequence = ["op_alloc", "alloc", "populate", "op_set_key", "op_info_multiple"]
    if len(steps) != 5 or len(observations) != 5:
        return False, False, "fixture must have exactly five captured API calls"
    if [step.get("op") for step in steps] != sequence:
        return False, False, "fixture is not the canonical keyed CBC capacity sequence"
    obs = {row.get("step"): row for row in observations}
    if set(obs) != set(range(5)):
        return False, False, "noncontiguous or duplicate observation steps"
    operation = steps[0].get("slot")
    key = steps[1].get("slot")
    required = ctypes.sizeof(OperationInfoHeader) + ctypes.sizeof(OperationInfoKey)
    if (not isinstance(operation, int) or not isinstance(key, int)
            or operation < 0 or key < 0 or operation == key
            or steps[0].get("algorithm") != AES_CBC_NOPAD
            or steps[0].get("mode") not in (0, 1) or steps[0].get("bits") != 128
            or steps[1].get("object_type") != AES_OBJECT or steps[1].get("bits") != 128
            or steps[2].get("slot") != key
            or not isinstance(steps[2].get("key_hex"), str)
            or len(steps[2]["key_hex"]) != 32
            or steps[3].get("slot") != operation or steps[3].get("key_slot") != key
            or steps[4].get("slot") != operation
            or steps[4].get("operation_size") != required - 1):
        return False, False, "live keyed operation or exact short-buffer capacity not established"
    for index in range(4):
        if (obs[index].get("op") != sequence[index]
                or obs[index].get("outcome") != "return"
                or obs[index].get("api_result") != 0):
            return False, False, "fixture prerequisite did not succeed"
    target = obs[4]
    if target.get("op") != "op_info_multiple":
        return False, False, "target observation operation differs from suite"
    met = (target.get("outcome") == "return"
           and target.get("api_result") == SHORT_BUFFER_ERROR
           and target.get("outputs", {}).get("operationSize") == required)
    return True, met, (f"capacity {required - 1}; required {required}; observed result "
                       f"{target.get('api_result')}, size {target.get('outputs', {}).get('operationSize')}")


VALIDATORS = {
    "set_key2_same_object": ("GP131-TEE_SetOperationKey2-same_object", "complete", "TEE_ERROR_SECURITY", same_key_pair),
    "free_operation_null": ("GP131-TEE_FreeOperation-null_noop", "partial", "void", free_operation_null),
    "copy_attrs_source_uninitialized": ("GP131-TEE_CopyObjectAttributes1-source_uninitialized", "complete", "panic", copy_attrs_source_uninitialized),
    "copy_attrs_destination_initialized": ("GP131-TEE_CopyObjectAttributes1-destination_initialized", "complete", "panic", copy_attrs_destination_initialized),
    "copy_attrs_aes_usage_relation": ("GP131-TEE_CopyObjectAttributes1-copy_attributes_and_usage", "partial", "TEE_SUCCESS", copy_attrs_aes_usage_relation),
    "operation_info_short_cbc": ("GP131-TEE_GetOperationInfoMultiple-short_structure", "complete", "TEE_ERROR_SHORT_BUFFER", operation_info_short_cbc),
}


def reviewed_manifest_evidence(manifest_path: Path | None, runs: Path,
                               catalog: dict[str, dict[str, Any]]) -> tuple[list[dict], list[dict]]:
    if manifest_path is None:
        return [], []
    manifest = read_json(manifest_path)
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("evidence"), list):
        raise ValueError("manifest needs schema_version=1 and evidence array")
    out, errors = [], []
    for item in manifest["evidence"]:
        source_id = item.get("source_case_id")
        run_name, case_id, validator_name = item.get("run"), item.get("case_id"), item.get("validator")
        if source_id not in catalog or validator_name not in VALIDATORS:
            errors.append({"entry": item, "reason": "unknown source case or validator"})
            continue
        expected_source_id, completeness, expected_result, validator = VALIDATORS[validator_name]
        if source_id != expected_source_id:
            errors.append({"entry": item, "reason": "validator/source-case mismatch"})
            continue
        source = catalog[source_id]
        if source["legacy_semantic_sha256"] != item.get("reviewed_semantic_sha256"):
            errors.append({"entry": item, "reason": "catalog case changed since review"})
            continue
        if source["legacy_semantic_record"].get("expect", {}).get("result") != expected_result:
            errors.append({"entry": item, "reason": "source expected result changed"})
            continue
        if (not isinstance(run_name, str) or Path(run_name).name != run_name
                or not isinstance(case_id, str)):
            errors.append({"entry": item, "reason": "invalid run or case identifier"})
            continue
        run_dir = runs / run_name
        try:
            summary = read_json(run_dir / "summary.json")
            if not valid_run(summary):
                raise ValueError("run capture or oracle is not qualifying")
            result = next(c for c in summary["cases"] if c["id"] == case_id)
            suite, actual = checked_files(run_dir, summary)
            scenario = next(c for c in suite["cases"] if c["id"] == case_id)
            observations = [row for row in actual if row.get("case") == case_id]
            established, met, detail = validator(scenario["steps"], observations)
            if not established:
                raise ValueError(detail)
            status = (("assessed_pass" if met else "assessed_fail") if completeness == "complete"
                      else "partial")
            out.append({"source_case_id": source_id,
                        "status": status,
                        "assessment_result": "pass" if met else "fail",
                        "run": run_name, "case_id": case_id,
                        "summary_path": str(run_dir / "summary.json"),
                        "scope": {
                            "set_key2_same_object": "same initialized key object in both key parameters; AES-XTS",
                            "free_operation_null": "NULL free and public operation information only; hidden state unobserved",
                            "copy_attrs_source_uninitialized": "isolated AES source-uninitialized partition",
                            "copy_attrs_destination_initialized": "isolated AES destination-initialized partition",
                            "copy_attrs_aes_usage_relation": "AES transient copy public metadata/usage only; key material and other types unobserved",
                            "operation_info_short_cbc": "AES-CBC one-key short buffer and GP [outbuf] required size",
                        }[validator_name],
                        "detail": detail, "origin": "reviewed_manifest"})
        except (OSError, ValueError, StopIteration, KeyError) as error:
            errors.append({"entry": item, "reason": str(error)})
    return out, errors


def aggregate(catalog: dict[str, dict[str, Any]], evidence: list[dict]) -> dict:
    by_source: dict[str, list[dict]] = defaultdict(list)
    for item in evidence:
        by_source[item["source_case_id"]].append(item)
    counts = Counter()
    records = []
    for source_id, source in sorted(catalog.items()):
        items = by_source[source_id]
        statuses = {item["status"] for item in items}
        if "assessed_fail" in statuses:
            status = "assessed_fail"
        elif "assessed_pass" in statuses:
            status = "assessed_pass"
        elif "partial" in statuses:
            status = "partial"
        else:
            status = "uncovered"
        counts[status] += 1
        records.append({"source_case_id": source_id, "api": source["api"],
                        "template": source["template"], "status": status,
                        "evidence": items})
    return {"counts": {key: counts[key] for key in
                       ("assessed_pass", "assessed_fail", "partial", "uncovered")},
            "cases": records}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--mapping", type=Path,
                        help="source-card-map.json; defaults next to the card catalog")
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, action="append", default=[],
                        help="reviewed evidence manifest; may be repeated")
    parser.add_argument("--exclude-run-prefix", default="",
                        help="omit these run directories from baseline evidence")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    catalog_raw = read_json(args.catalog)
    mapping = read_json(args.mapping or args.catalog.with_name("source-card-map.json"))
    catalog = catalog_cases(catalog_raw, mapping)
    old_evidence, scan_stats = existing_assessments(args.runs, catalog,
                                                    args.exclude_run_prefix)
    reviewed_evidence, manifest_errors = [], []
    for manifest_path in args.manifest:
        items, errors = reviewed_manifest_evidence(manifest_path, args.runs, catalog)
        reviewed_evidence.extend(items)
        manifest_errors.extend(errors)
    result = aggregate(catalog, old_evidence + reviewed_evidence)
    result.update({"schema_version": 1, "gp_version": catalog_raw["gp_version"],
                   "denominator": len(catalog),
                   "denominator_note": "927 obligation cases; 26 supporting records excluded from 953 source records",
                   "interpretation": {"assessed_pass": "complete source-case precondition and expected observation evaluated; matched",
                                      "assessed_fail": "complete source-case precondition and expected observation evaluated; differed",
                                      "partial": "scoped or incomplete binding; not full source-case coverage",
                                      "uncovered": "no qualifying case-level evidence"},
                   "coverage_scanned": {"runs": str(args.runs), "stats": scan_stats},
                   "manifest_errors": manifest_errors})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"counts": result["counts"], "denominator": result["denominator"],
                      "scan": scan_stats, "manifest_errors": len(manifest_errors)}, ensure_ascii=False))
    if manifest_errors:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
