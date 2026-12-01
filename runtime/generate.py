#!/usr/bin/env python3
"""Find API sequences with Maude LTL, using a JSON candidate input domain.

The JSON supplies individual calls and finite exploration limits, never a call
order. Every candidate can follow every completed call. The GP model determines
returns and state changes, and each scenario's LTL selects a witness prefix.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import model_adapter


ROOT = Path(__file__).resolve().parents[3]
KNOWN_USAGE_MASK = 0x7F
# Names only: each scenario module owns its state predicate and LTL formula.
GOALS = {
    "all": ("MBT-TOY-TEST-ALL", "reachAny", "mbtAnyTarget"),
    "usage-zero": ("MBT-TOY-TEST-USAGE-ZERO", "reachUsageZero", "mbtUsageZeroTarget"),
    "panic": ("MBT-TOY-TEST-PANIC", "reachPanic", "mbtPanicTarget"),
    "usage-transition": ("MBT-TOY-TEST-USAGE-TRANSITION", "reachUsageTransition", "mbtUsageTransitionTarget"),
    "usage-reset": ("MBT-TOY-TEST-USAGE-RESET", "reachUsageReset", "mbtUsageResetTarget"),
    "null-response": ("MBT-TOY-TEST-NULL-RESPONSE", "reachNullResponse", "mbtNullResponseTarget"),
    "null-noop": ("MBT-TOY-TEST-NULL-NOOP", "reachNullNoop", "mbtNullNoopTarget"),
    "object-independence": ("MBT-TOY-TEST-OBJECT-INDEPENDENCE", "reachObjectIndependence", "mbtObjectIndependenceTarget"),
    "populate-lifecycle": ("MBT-TOY-TEST-POPULATE-LIFECYCLE", "reachPopulateLifecycle", "mbtPopulateLifecycleTarget"),
    "populate-twice": ("MBT-TOY-TEST-POPULATE-TWICE", "reachPopulateTwice", "mbtPopulateTwiceTarget"),
    "operation-key": ("MBT-TOY-TEST-OPERATION-KEY", "reachOperationKey", "mbtOperationKeyTarget"),
    "operation-key2": ("MBT-TOY-TEST-OPERATION-KEY2", "reachOperationKey2", "mbtOperationKey2Target"),
    "operation-copy": ("MBT-TOY-TEST-OPERATION-COPY", "reachOperationCopy", "mbtOperationCopyTarget"),
    "copy-attributes": ("MBT-TOY-TEST-COPY-ATTRS", "reachCopyAttrs", "mbtCopyAttrsTarget"),
    "operation-null-noop": ("MBT-TOY-TEST-OPERATION-NULL-NOOP", "reachOperationNull", "mbtOperationNullTarget"),
    "operation-same-key": ("MBT-TOY-TEST-OPERATION-SAME-KEY", "reachSameKey", "mbtSameKeyTarget"),
    "operation-copy-incompatible": ("MBT-TOY-TEST-OPERATION-COPY-INCOMPATIBLE", "reachCopyIncompatible", "mbtCopyIncompatibleTarget"),
    "operation-copy-oversize": ("MBT-TOY-TEST-OPERATION-COPY-OVERSIZE", "reachCopyOversize", "mbtCopyOversizeTarget"),
    "close-null": ("MBT-TOY-TEST-OBJECT-ADDITIONAL", "reachCloseNull", "mbtCloseNullTarget"),
    "generate-key": ("MBT-TOY-TEST-OBJECT-ADDITIONAL", "reachGenerateKey", "mbtGenerateKeyTarget"),
    "operation-info-initial": ("MBT-TOY-TEST-OPERATION-INFO-INITIAL", "reachOperationInfoInitial", "mbtOperationInfoInitialTarget"),
    "operation-copy-success": ("MBT-TOY-TEST-OPERATION-COPY-SUCCESS", "reachCopySuccess", "mbtCopySuccessTarget"),
    "operation-copy-unkeyed": ("MBT-TOY-TEST-OPERATION-COPY-UNKEYED", "reachCopyUnkeyed", "mbtCopyUnkeyedTarget"),
    "digest-short-buffer": ("MBT-DIGEST-SHORT-GOAL", "reachDigestShortBuffer", "mbtDigestShortBufferTarget"),
    "digest-final-hash": ("MBT-DIGEST-FINAL-GOAL", "reachDigestFinalHash", "mbtDigestFinalHashTarget"),
    "digest-extract": ("MBT-DIGEST-EXTRACT-GOAL", "reachDigestExtract", "mbtDigestExtractTarget"),
    "operation-reset-keyed": ("MBT-RESET-OP-KEYED-GOAL", "reachResetOpKeyed", "mbtResetOpKeyedTarget"),
    "object-info-initial": ("MBT-OBJECT-INFO-INITIAL-GOAL", "reachObjectInfoInitial", "mbtObjectInfoInitialTarget"),
    "allocate-initial": ("MBT-OBJECT-INFO-INITIAL-GOAL", "reachObjectInfoInitial", "mbtObjectInfoInitialTarget"),
    "operation-info-multiple-short": ("MBT-TOY-TEST-OPERATION-INFO-MULTIPLE-SHORT", "reachOperationInfoMultipleShort", "mbtOperationInfoMultipleShortTarget"),
    "operation-info-multiple-full": ("MBT-TOY-TEST-OPERATION-INFO-MULTIPLE-FULL", "reachOperationInfoMultipleFull", "mbtOperationInfoMultipleFullTarget"),
    "populate-copy": ("MBT-POPULATE-COPY-GOAL", "reachPopulateCopy", "mbtPopulateCopyTarget"),
    "copy-material-derived": ("MBT-COPY-MATERIAL-GOAL", "reachCopyMaterial", "mbtCopyMaterialTarget"),
    "generate-key-repeated": ("MBT-SOURCE-GENERATE-REPEATED-GOAL", "reachGenerateRepeated", "mbtGenerateRepeatedTarget"),
    "generate-key-oversized": ("MBT-SOURCE-GENERATE-OVERSIZED-GOAL", "reachGenerateOversized", "mbtGenerateOversizedTarget"),
    "operation-reset-unkeyed": ("MBT-SOURCE-RESET-UNKEYED-GOAL", "reachResetUnkeyed", "mbtResetUnkeyedTarget"),
    "operation-clear-key": ("MBT-CLEAR-KEY-GOAL", "reachClearKey", "mbtCKTarget"),
    "digest-accumulate": ("MBT-DIGEST-ACCUMULATE-GOAL", "reachDigestAccum", "mbtDigestAccumTarget"),
}

# Explicitly reviewed semantic bindings, not a natural-language parser. A change
# to a source contract must be reviewed before reusing its concrete monitor.
USAGE_CASE_BINDINGS = {
    "GP131-TEE_RestrictObjectUsage1-usage_bit_old0_mask0": (0, 0, "4427c44a384c141377dad9916f552437ca6aa90dc60a8810c5f5486a88547dcc"),
    "GP131-TEE_RestrictObjectUsage1-usage_bit_old0_mask1": (0, 1, "91c513d517936e97bf4aebd2f308844ea46278d124dfbbc102bd124949f73a39"),
    "GP131-TEE_RestrictObjectUsage1-usage_bit_old1_mask0": (1, 0, "14505b23d0a79ce2ecbebb52727e2be480a34afb5f7cc905c9bc447e5267b46b"),
    "GP131-TEE_RestrictObjectUsage1-usage_bit_old1_mask1": (1, 1, "be8288e03f203966b99fb5ea9a97f14f6cdd928be8fbc620b736dee44ecce76b"),
}
RESET_SOURCE_CASE = "GP131-TEE_ResetTransientObject-reset_material_and_rights"
RESET_SEMANTIC_SHA256 = "b536f8338adeafd93cf37a4252f93d4a880f3431277e60315632eb7bf894ba92"

MODEL_API_NAMES = {
    "TEE_GetObjectInfo1": "GetObjectInfo1", "TEE_RestrictObjectUsage1": "RestrictObjectUsage1",
    "TEE_FreeTransientObject": "FreeTransientObject", "TEE_ResetTransientObject": "ResetTransientObject",
}
CONTRACT_CASES = {
    "GP131-TEE_GetObjectInfo1-invalid_handle": ("TEE_GetObjectInfo1", "terminal_response", "16d7e2518d82359799195d7435de5166bcf7a7d887230d5666e48d996a2b15fe"),
    "GP131-TEE_RestrictObjectUsage1-invalid_handle": ("TEE_RestrictObjectUsage1", "terminal_response", "d5299649c8a7f70b8dcfdd758085e9da6111b9ffc8185498c3f5eb47fd6befc5"),
    "GP131-TEE_FreeTransientObject-null_noop": ("TEE_FreeTransientObject", "resource_lifecycle", "a39665c5e50754f5149fba55ff4efc1e2333d21fe5ce89ab75accf61c739b4eb"),
    "GP131-TEE_ResetTransientObject-null_noop": ("TEE_ResetTransientObject", "state_transition", "a29fbb4fa638b7eab9a7ea5256bc07571d9a62ff54fc94cbd0bba436362e886a"),
    "GP131-TEE_AllocateTransientObject-allocate_initial_state": ("TEE_AllocateTransientObject", "resource_lifecycle", "a51fdcae3536b2a369228857806dc24f5330de44ad2a6fab4d57a92859ef59ac"),
    "GP131-TEE_GetObjectInfo1-transient_information": ("TEE_GetObjectInfo1", "data_relation", "740b2556e9a68c67c2380e9a637c17d53e731abc87cccef6660cf9262badde3d"),
    "GP131-TEE_RestrictObjectUsage1-usage_bit_old1_mask0": ("TEE_RestrictObjectUsage1", "state_transition", "14505b23d0a79ce2ecbebb52727e2be480a34afb5f7cc905c9bc447e5267b46b"),
    RESET_SOURCE_CASE: ("TEE_ResetTransientObject", "state_transition", RESET_SEMANTIC_SHA256),
    "GP131-TEE_FreeTransientObject-deallocate_transient": ("TEE_FreeTransientObject", "resource_lifecycle", "43f74787bc28079f00890ce9f2e132a1fa6cf6829968f1a02ad5bb81c0903bdf"),
}


def semantic_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


def load_requirement_catalog(catalog_path: Path) -> dict:
    """Present reviewed source records from cards without reading the retired catalog.

    The compatibility view keeps existing scoped binding metadata stable while
    the card and source-map hashes prove that both representations were reviewed.
    """
    catalog = json.loads(catalog_path.read_text(), object_pairs_hook=unique_object)
    if catalog.get("schema_version") == 2:
        # Only for before/after comparison while the old source is still present.
        return catalog
    if catalog.get("schema_version") != 1 or catalog.get("gp_version") != "1.3.1":
        raise model_adapter.ModelError("requirement cards need GP 1.3.1 schema 1")
    map_path = catalog_path.with_name("source-card-map.json")
    mapping = json.loads(map_path.read_text(), object_pairs_hook=unique_object)
    if mapping.get("schema_version") != 1 or len(mapping.get("records", [])) != 953:
        raise model_adapter.ModelError("source-card-map must preserve all 953 source records")
    cards = {card["id"]: card for card in catalog.get("cards", [])}
    excluded = {item["id"]: item for item in catalog.get("excluded", [])}
    if len(cards) != 927 or len(excluded) != 26:
        raise model_adapter.ModelError("requirement cards/exclusions must preserve 927/26 records")
    instances = []
    seen = set()
    for entry in mapping["records"]:
        ident = entry["source_id"]
        if ident in seen:
            raise model_adapter.ModelError(f"duplicate mapped source record: {ident}")
        seen.add(ident)
        semantic = entry.get("legacy_semantic_record")
        if not isinstance(semantic, dict) or semantic_digest(semantic) != entry.get("legacy_semantic_sha256"):
            raise model_adapter.ModelError(f"source semantic digest mismatch: {ident}")
        collection = entry.get("collection")
        if collection not in ("cards", "excluded"):
            raise model_adapter.ModelError(f"unknown source collection: {collection}")
        item = (cards.get(entry.get("card_id")) if collection == "cards"
                else excluded.get(ident))
        if item is None or semantic_digest(item) != entry.get("card_semantic_sha256"):
            raise model_adapter.ModelError(f"card semantic digest mismatch: {ident}")
        if collection != "cards":
            continue
        case = dict(semantic)
        case.update({
            "id": ident, "api": item["function"],
            "record_role": "implementation_obligation",
            "formalization_status": "predicate_binding_required" if item["formalized"] else "not_yet",
            "goal_binding": {"status": "reviewed_partial_binding" if item["formalized"] else "anchor_only"},
        })
        instances.append({
            "id": entry["instance_id"], "api": item["function"],
            "template_ref": entry["template_ref"], "cases": [case],
        })
    if len(instances) != 927:
        raise model_adapter.ModelError("card mapping did not preserve 927 obligation cases")
    return {"schema_version": 2, "gp_version": "1.3.1",
            "obligation_instances": instances}


def render_gp_objectives(catalog: dict, registry: dict) -> str:
    """Render one Maude target equation per currently executable binding variant."""
    cards = {card["id"]: card for card in catalog["cards"]}
    if len(cards) != 927 or registry.get("schema_version") != 1:
        raise model_adapter.ModelError("invalid card catalog or objective binding registry")

    def source_location(card: dict) -> str:
        source = card["source"]
        pages = source["pages"]
        page_text = (f"p. {pages[0]}" if len(pages) == 1 else
                     "pp. " + ", ".join(str(page) for page in pages))
        part = source.get("part") or "part not yet verified"
        return f"GP 1.3.1 section {source['section']}, {page_text}, {part}"

    def source_comments(binding: dict, card: dict | None, ident: str,
                        params: dict, bits: list[int]) -> list[str]:
        comments = [""]
        if card is None:
            comments.append(f"  --- Derived objective {ident}; no direct GP requirement card.")
        else:
            comments.append(f"  --- Source: {source_location(card)}; card {ident}.")
        for anchor_id in binding.get("anchor_card_ids", []):
            anchor = cards[anchor_id]
            comments.append(f"  --- Anchor: {anchor_id}; {source_location(anchor)}.")
        scope = binding["scope"]
        comments.append(f"  --- Binding fixture: {scope['fixture']}.")
        comments.append(f"  --- Observed projection: {scope['observed_projection']}.")
        if scope.get("not_covered"):
            comments.append("  --- Outside binding: " + "; ".join(scope["not_covered"]) + ".")
        role = params.get("usage_bits_role")
        if role:
            label = ("GP card variant b" if role == "gp_card_variant" else
                     "binding observation probe" if role == "observation_partition" else role)
            comments.append(f"  --- {label}: " + ", ".join(str(bit) for bit in bits) + ".")
        return comments

    api_names = {
        "TEE_GetObjectInfo1": "GetObjectInfo1",
        "TEE_RestrictObjectUsage1": "RestrictObjectUsage1",
        "TEE_FreeTransientObject": "FreeTransientObject",
        "TEE_ResetTransientObject": "ResetTransientObject",
    }
    lines = [
        "--- Generated from GP requirement cards and reviewed scoped objective bindings.",
        "--- Each equation is one executable (card or derived goal, reviewed binding partition).",
        "--- The target selects raw observations; GP postconditions remain oracle assertions.",
        "omod MBT-GP-OBJECTIVES is",
        "  pr MBT-REQ-OBJECTIVE .",
        "  pr MBT-TOY-TEST-POPULATE-LIFECYCLE .",
        "  pr MBT-TOY-TEST-POPULATE-TWICE .",
        "  pr MBT-TOY-TEST-COPY-ATTRS .",
        "  pr MBT-TOY-TEST-OPERATION-NULL-NOOP .",
        "  pr MBT-TOY-TEST-OPERATION-SAME-KEY .",
        "  pr MBT-TOY-TEST-OPERATION-COPY-INCOMPATIBLE .",
        "  pr MBT-TOY-TEST-OPERATION-COPY-OVERSIZE .",
        "  pr MBT-TOY-TEST-OBJECT-ADDITIONAL .",
        "  pr MBT-TOY-TEST-OPERATION-INFO-INITIAL .",
        "  pr MBT-TOY-TEST-OPERATION-COPY-SUCCESS .",
        "  pr MBT-TOY-TEST-OPERATION-COPY-UNKEYED .",
        "  pr MBT-DIGEST-SHORT-GOAL .",
        "  pr MBT-DIGEST-FINAL-GOAL .",
        "  pr MBT-DIGEST-EXTRACT-GOAL .",
        "  pr MBT-RESET-OP-KEYED-GOAL .",
        "  pr MBT-OBJECT-INFO-INITIAL-GOAL .",
        "  pr MBT-TOY-TEST-OPERATION-INFO-MULTIPLE-SHORT .",
        "  pr MBT-TOY-TEST-OPERATION-INFO-MULTIPLE-FULL .",
        "  pr MBT-POPULATE-COPY-GOAL .",
        "  pr MBT-COPY-MATERIAL-GOAL .",
        "  pr MBT-SOURCE-GENERATE-REPEATED-GOAL .",
        "  pr MBT-SOURCE-GENERATE-OVERSIZED-GOAL .",
        "  pr MBT-SOURCE-RESET-UNKEYED-GOAL .",
        "  pr MBT-CLEAR-KEY-GOAL .",
        "  pr MBT-DIGEST-ACCUMULATE-GOAL .",
        "  op gpTarget : String String Nat Int Int -> Prop .",
        "  op gpObjective : String String Nat Int Int -> Formula .",
        "  vars GOAL ID : String .",
        "  var BIT : Nat .",
        "  vars WATCH ACTOR : Int .",
        "  eq gpObjective(GOAL, ID, BIT, WATCH, ACTOR) =",
        "    <> gpTarget(GOAL, ID, BIT, WATCH, ACTOR) .",
        "",
    ]
    seen = set()
    for binding in registry.get("bindings", []):
        goal = binding["goal_family"]
        ident = binding.get("card_id") or binding.get("derived_id")
        if (goal, ident) in seen:
            raise model_adapter.ModelError(f"duplicate objective binding: {goal}/{ident}")
        seen.add((goal, ident))
        card = cards.get(binding.get("card_id"))
        if binding.get("card_id") and (card is None or not card["formalized"]):
            raise model_adapter.ModelError(f"unstructured card has executable objective: {ident}")
        params = binding.get("parameters", {})
        bits = params.get("usage_bits", [0])
        if not isinstance(bits, list) or not bits or any(type(bit) is not int for bit in bits):
            raise model_adapter.ModelError(f"invalid usage-bit variants: {ident}")
        if goal in {"object-independence", "copy-material-derived"}:
            if not all(anchor in cards for anchor in binding.get("anchor_card_ids", [])):
                raise model_adapter.ModelError(f"missing derived objective anchor: {ident}")
        elif card is not None:
            expected = {
                "usage-transition": "TEE_RestrictObjectUsage1",
                "usage-reset": "TEE_ResetTransientObject",
                "populate-lifecycle": "TEE_ResetTransientObject",
                "populate-twice": "TEE_PopulateTransientObject",
                "copy-attributes": "TEE_CopyObjectAttributes1",
                "operation-null-noop": "TEE_FreeOperation",
                "operation-same-key": "TEE_SetOperationKey2",
                "operation-copy-incompatible": "TEE_CopyOperation",
                "operation-copy-oversize": "TEE_CopyOperation",
                "close-null": "TEE_CloseObject",
                "generate-key": "TEE_GenerateKey",
                "operation-info-initial": "TEE_GetOperationInfo",
                "operation-copy-success": "TEE_CopyOperation",
                "operation-copy-unkeyed": "TEE_CopyOperation",
                "digest-short-buffer": "TEE_DigestDoFinal",
                "digest-final-hash": "TEE_DigestDoFinal",
                "digest-extract": "TEE_DigestExtract",
                "operation-reset-keyed": "TEE_ResetOperation",
                "object-info-initial": "TEE_GetObjectInfo1",
                "allocate-initial": "TEE_AllocateTransientObject",
                "operation-info-multiple-short": "TEE_GetOperationInfoMultiple",
                "operation-info-multiple-full": "TEE_GetOperationInfoMultiple",
                "populate-copy": "TEE_PopulateTransientObject",
                "generate-key-repeated": "TEE_GenerateKey",
                "generate-key-oversized": "TEE_GenerateKey",
                "operation-reset-unkeyed": "TEE_ResetOperation",
                "operation-clear-key": "TEE_SetOperationKey",
                "digest-accumulate": "TEE_DigestUpdate",
            }.get(goal)
            if expected and card["function"] != expected:
                raise model_adapter.ModelError(f"card/API mismatch: {ident}")
        lines.extend(source_comments(binding, card, ident, params, bits))
        for bit in bits:
            if goal == "usage-transition":
                old, requested = params["old_bit"], params["requested_bit"]
                if (card["precondition"][0]["is"] != ("set" if old else "cleared")
                        or card["arguments"]["objectUsage"]["is"] != ("set" if requested else "cleared")):
                    raise model_adapter.ModelError(f"card/bit objective mismatch: {ident}")
                term = (f"req(mbtUsagePre({bit}, {old}), "
                        f"mbtRestrictCall({bit}, {requested}), mbtInfoProbe)")
            elif goal == "usage-reset":
                term = f"req(mbtResetPre({bit}), mbtResetCall, mbtInfoProbe)"
            elif goal == "null-response":
                api = api_names[card["function"]]
                term = f"req(mbtNullPre, mbtNullCall({api}), mbtNoProbe)"
            elif goal == "null-noop":
                if card["arguments"].get("object", object()) is not None:
                    raise model_adapter.ModelError(f"NULL card does not specify NULL: {ident}")
                api = api_names[card["function"]]
                term = (f"req(mbtNoopPre(WATCH, {bit}), mbtNoopCall({api}), "
                        "mbtWatchInfoProbe(WATCH))")
            elif goal == "object-independence":
                api = api_names[params["actor_api"]]
                term = (f"req(mbtIsolationPre(WATCH, {bit}), "
                        f"mbtIsolationCall({api}, ACTOR), mbtWatchInfoProbe(WATCH))")
            elif goal == "populate-lifecycle":
                term = f"mbtPopulateLifecycleTarget(WATCH, {bit})"
            elif goal == "populate-twice":
                term = "mbtPopulateTwiceTarget(WATCH)"
            elif goal == "copy-attributes":
                branch = params.get("branch")
                if branch not in {"success", "source_uninitialized", "destination_initialized"}:
                    raise model_adapter.ModelError(f"unsupported CopyObjectAttributes1 branch: {ident}")
                term = f'mbtCopyAttrsTarget("{branch}", WATCH, ACTOR)'
            elif goal == "operation-null-noop":
                if card["arguments"].get("operation", object()) is not None:
                    raise model_adapter.ModelError(f"NULL operation card does not specify NULL: {ident}")
                term = "mbtOperationNullTarget(WATCH)"
            elif goal == "operation-same-key":
                term = "mbtSameKeyTarget(WATCH, ACTOR)"
            elif goal == "operation-copy-incompatible":
                if params.get("reason") != "mode_mismatch":
                    raise model_adapter.ModelError(f"unsupported CopyOperation partition: {ident}")
                term = "mbtCopyIncompatibleTarget(WATCH, ACTOR)"
            elif goal == "operation-copy-oversize":
                if params.get("reason") != "source_key_exceeds_destination_max":
                    raise model_adapter.ModelError(f"unsupported CopyOperation partition: {ident}")
                term = "mbtCopyOversizeTarget(WATCH, ACTOR)"
            elif goal == "close-null":
                term = "mbtCloseNullTarget(WATCH)"
            elif goal == "generate-key":
                term = "mbtGenerateKeyTarget(WATCH)"
            elif goal == "operation-info-initial":
                term = "mbtOperationInfoInitialTarget(WATCH)"
            elif goal == "operation-copy-success":
                term = "mbtCopySuccessTarget(WATCH, ACTOR)"
            elif goal == "operation-copy-unkeyed":
                term = "mbtCopyUnkeyedTarget(WATCH, ACTOR)"
            elif goal == "digest-short-buffer":
                term = "mbtDigestShortBufferTarget"
            elif goal == "digest-final-hash":
                term = "mbtDigestFinalHashTarget"
            elif goal == "digest-extract":
                term = "mbtDigestExtractTarget"
            elif goal == "operation-reset-keyed":
                term = "mbtResetOpKeyedTarget(WATCH)"
            elif goal in {"object-info-initial", "allocate-initial"}:
                term = "mbtObjectInfoInitialTarget(WATCH)"
            elif goal == "operation-info-multiple-short":
                term = "mbtOperationInfoMultipleShortTarget(WATCH)"
            elif goal == "operation-info-multiple-full":
                term = "mbtOperationInfoMultipleFullTarget(WATCH)"
            elif goal == "populate-copy":
                term = "mbtPopulateCopyTarget(WATCH)"
            elif goal == "copy-material-derived":
                term = "mbtCopyMaterialTarget(ACTOR, WATCH)"
            elif goal == "generate-key-repeated":
                term = "mbtGenerateRepeatedTarget(WATCH)"
            elif goal == "generate-key-oversized":
                term = "mbtGenerateOversizedTarget(WATCH)"
            elif goal == "operation-reset-unkeyed":
                term = "mbtResetUnkeyedTarget(WATCH)"
            elif goal == "operation-clear-key":
                term = "mbtCKTarget(ACTOR, WATCH)"
            elif goal == "digest-accumulate":
                term = "mbtDigestAccumTarget(WATCH)"
            else:
                raise model_adapter.ModelError(f"unsupported objective binding goal: {goal}")
            lines.append(f'  eq gpTarget("{goal}", "{ident}", {bit}, WATCH, ACTOR) = {term} .')
    lines.extend(["endom", ""])
    return "\n".join(lines)


def reviewed_objective_binding(root: Path, catalog_path: Path, goal: str,
                               binding: dict, usage_bit: int | None) -> tuple[str, int, int, int]:
    """Validate the selected card/derived objective before using its generated equation."""
    cards = json.loads(catalog_path.read_text(), object_pairs_hook=unique_object)
    mapping = json.loads(catalog_path.with_name("source-card-map.json").read_text(),
                         object_pairs_hook=unique_object)
    registry_path = root / "formal_model/driver/catalog/objective-bindings.json"
    registry = json.loads(registry_path.read_text(), object_pairs_hook=unique_object)
    if cards.get("schema_version") != 1 or registry.get("schema_version") != 1:
        raise model_adapter.ModelError("generated objectives require card schema and registry version 1")
    ident = binding["source_case_id"]
    matches = [item for item in registry.get("bindings", [])
               if item.get("goal_family") == goal
               and (item.get("card_id") or item.get("derived_id")) == ident]
    if len(matches) != 1:
        raise model_adapter.ModelError(f"unreviewed card objective: {goal}/{ident}")
    selected = matches[0]
    bit = usage_bit if usage_bit is not None else 0
    if bit not in selected.get("parameters", {}).get("usage_bits", [0]):
        raise model_adapter.ModelError(f"unreviewed card objective variant: {goal}/{ident}/{bit}")
    card_by_id = {card["id"]: card for card in cards["cards"]}
    map_by_id = {entry["source_id"]: entry for entry in mapping["records"]}
    if selected.get("card_id"):
        card = card_by_id[ident]
        mapped = map_by_id[ident]
        if semantic_digest(card) != mapped["card_semantic_sha256"]:
            raise model_adapter.ModelError(f"changed card requires objective review: {ident}")
        binding["card_id"] = ident
        binding["card_semantic_sha256"] = mapped["card_semantic_sha256"]
    else:
        binding["anchor_card_ids"] = selected["anchor_card_ids"]
        binding["anchor_card_hashes"] = {
            anchor: map_by_id[anchor]["card_semantic_sha256"]
            for anchor in selected["anchor_card_ids"]
        }
    binding["objective_binding_file"] = str(registry_path.resolve())
    binding["objective_binding_sha256"] = hashlib.sha256(registry_path.read_bytes()).hexdigest()
    watch = binding.get("watched_slot", 0)
    actor = binding.get("actor_slot", 0)
    return ident, bit, watch, actor


def compile_contract_requirement(catalog_path: Path, goal: str, source_case_id: str | None,
                                 usage_bit: int | None, inputs: dict[int, dict], names: dict[str, int],
                                 policy: dict, actor_api: str | None, actor_name: str | None,
                                 watched_name: str | None) -> dict:
    """Compile only reviewed NULL contracts or an explicit derived frame property."""
    catalog = load_requirement_catalog(catalog_path)
    if catalog.get("schema_version") != 2 or catalog.get("gp_version") != "1.3.1":
        raise model_adapter.ModelError("contract binding requires normalized GP 1.3.1 schema 2")

    def source(ident: str) -> tuple[dict, dict, str]:
        if ident not in CONTRACT_CASES:
            raise model_adapter.ModelError("unreviewed contract source case")
        expected_api, _legacy_template, reviewed = CONTRACT_CASES[ident]
        found = [(i, c) for i in catalog.get("obligation_instances", []) for c in i.get("cases", []) if c.get("id") == ident]
        if len(found) != 1:
            raise model_adapter.ModelError("contract case must occur exactly once")
        instance, case = found[0]
        if (instance.get("api") != expected_api or case.get("api") != expected_api
                or case.get("record_role") != "implementation_obligation"
                or "block" in str(case.get("formalization_status", "")).lower()
                or "block" in str(case.get("goal_binding", {}).get("status", "")).lower()):
            raise model_adapter.ModelError("invalid, blocked or non-oracle contract source")
        keys = ("kind", "source", "precondition", "input_condition", "observe", "expect", "goal_template", "notes")
        if not all(k in case for k in keys):
            raise model_adapter.ModelError("source contract has missing semantic fields")
        digest = hashlib.sha256(json.dumps({k: case[k] for k in keys}, sort_keys=True,
            separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        if digest != reviewed:
            raise model_adapter.ModelError("source contract changed; review the binding before reuse")
        return instance, case, digest

    def named(name: str | None) -> int:
        if not isinstance(name, str) or name not in names:
            raise model_adapter.ModelError("explicit actor/watch binding must name a Profile object binding")
        slot = names[name]
        if not any(a["slot"] == slot for a in inputs.values()):
            raise model_adapter.ModelError("actor/watch binding is not an object input")
        return slot

    for a in inputs.values():
        if a["op"] not in {"alloc", "info", "restrict", "reset", "free"} or "usage_ref" in a:
            raise model_adapter.ModelError("contract backend requires the five-API literal-mask fixture")
        if a["op"] == "alloc" and a["bits"] != 128:
            raise model_adapter.ModelError("the reviewed NULL/frame fixture is limited to AES-128")
    base = {
        "status": "partial_binding", "catalog_file": str(catalog_path.resolve()),
        "catalog_sha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
        "scope": {"object": "uninitialized AES-128 transient objects", "environment": "normal",
                  "usage_projection": "GP-defined bits, mask 0x7f",
                  "unsupported": ["stale/foreign handle values", "key material/zeroization", "all internal resource effects", "handleFlags", "full uint32_t usage"]},
    }
    if goal == "null-response":
        if source_case_id not in {"GP131-TEE_GetObjectInfo1-invalid_handle", "GP131-TEE_RestrictObjectUsage1-invalid_handle"}:
            raise model_adapter.ModelError("null-response requires the reviewed Info/Restrict invalid-handle source")
        if usage_bit is not None or actor_api is not None or actor_name is not None or watched_name is not None:
            raise model_adapter.ModelError("null-response accepts no bit/actor/watch parameters")
        instance, case, digest = source(source_case_id)
        return {**base, "template": "terminal_response", "api": instance["api"],
                "instance_id": instance["id"], "source_case_id": source_case_id,
                "case_semantic_sha256": digest, "source": case["source"],
                "exercise": "observe the raw response to the explicitly NULL input; do not require Panic in the target",
                "assertion": "the isolated mandatory NULL-handle violation panics the TA; TARGET_DEAD with TEE origin",
                "source_case_coverage": "NULL partition only; no stale or foreign-handle claim"}
    if type(usage_bit) is not int or usage_bit not in (1, 2, 4, 8, 16, 32, 64):
        raise model_adapter.ModelError("contract observation requires one GP-defined --usage-bit")
    watched_slot = named(watched_name)
    object_slots = {a["slot"] for a in inputs.values() if a["slot"] >= 0}
    if goal == "null-noop":
        if source_case_id not in {"GP131-TEE_FreeTransientObject-null_noop", "GP131-TEE_ResetTransientObject-null_noop"}:
            raise model_adapter.ModelError("null-noop requires the reviewed Free/Reset NULL no-op source")
        if actor_api is not None or actor_name is not None or object_slots != {watched_slot}:
            raise model_adapter.ModelError("null-noop supports one watched object and an explicit NULL call")
        instance, case, digest = source(source_case_id)
        return {**base, "template": instance["template_ref"], "api": instance["api"],
                "instance_id": instance["id"], "source_case_id": source_case_id,
                "case_semantic_sha256": digest, "source": case["source"],
                "watched_slot": watched_slot, "watched_binding": watched_name, "usage_bit": usage_bit,
                "exercise": "pre-Info with watched bit clear; NULL call; raw post-Info or early abnormal response",
                "assertion": "normal void return and unchanged six-field public metadata",
                "source_case_coverage": "observable no-op only; not a proof of all internal state/resource effects"}
    if goal != "object-independence":
        raise model_adapter.ModelError("unsupported contract goal family")
    if source_case_id is not None or actor_api not in {"TEE_RestrictObjectUsage1", "TEE_ResetTransientObject", "TEE_FreeTransientObject"}:
        raise model_adapter.ModelError("object-independence requires --actor-api and derives its own objective ID")
    actor_slot = named(actor_name)
    if actor_slot == watched_slot or object_slots != {actor_slot, watched_slot} or any(a["slot"] < 0 for a in inputs.values()):
        raise model_adapter.ModelError("object-independence requires two distinct named non-NULL object slots")
    if policy.get("handle") != "require-bound":
        raise model_adapter.ModelError("object-independence requires handle=require-bound so the actor call is materializable")
    primary = {"TEE_RestrictObjectUsage1": "GP131-TEE_RestrictObjectUsage1-usage_bit_old1_mask0",
               "TEE_ResetTransientObject": RESET_SOURCE_CASE,
               "TEE_FreeTransientObject": "GP131-TEE_FreeTransientObject-deallocate_transient"}[actor_api]
    anchors = ["GP131-TEE_AllocateTransientObject-allocate_initial_state", "GP131-TEE_GetObjectInfo1-transient_information", primary]
    reviewed = [(ident, source(ident)) for ident in anchors]
    digests = {ident: record[2] for ident, record in reviewed}
    composite = hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest()
    return {**base, "template": "data_relation", "api": actor_api,
            "instance_id": f"DERIVED-INSTANCE::{actor_api}::object-independence",
            "source_case_id": f"DERIVED-GP131-{actor_api}-other_object_metadata",
            "source_case_ids": anchors, "source_semantic_hashes": digests, "case_semantic_sha256": composite,
            "derivation": "API-scoped effects on independently allocated objects; anchors are supporting source clauses, not assertions that entire source cases are exercised",
            "source_sections": ["2.4", "5.5.1", {"TEE_RestrictObjectUsage1": "5.5.2", "TEE_ResetTransientObject": "5.6.3", "TEE_FreeTransientObject": "5.6.2"}[actor_api]],
            "actor_slot": actor_slot, "watched_slot": watched_slot, "actor_binding": actor_name,
            "watched_binding": watched_name, "usage_bit": usage_bit,
            "exercise": "two independently allocated live bindings; pre-Info of watched object with bit clear; actor call; raw post-Info or early abnormal response",
            "assertion": "actor call has its normal return form and leaves watched metadata unchanged",
            "source_case_coverage": "derived projected independence only; actor post-state, key material and full API obligations remain separate"}


COPY_ATTRIBUTE_BRANCHES = {
    "GP131-TEE_CopyObjectAttributes1-copy_attributes_and_usage": "success",
    "GP131-TEE_CopyObjectAttributes1-source_uninitialized": "source_uninitialized",
    "GP131-TEE_CopyObjectAttributes1-destination_initialized": "destination_initialized",
}
OPERATION_NULL_CARD = "GP131-TEE_FreeOperation-null_noop"
SAME_KEY_CARD = "GP131-TEE_SetOperationKey2-same_object"
COPY_OPERATION_INCOMPATIBLE_CARD = "GP131-TEE_CopyOperation-incompatible_handles"
MODEL_FREE_CARD_BY_GOAL = {
    "close-null": "GP131-TEE_CloseObject-null_noop",
    "generate-key": "GP131-TEE_GenerateKey-random_material_initializes",
    "operation-info-initial": "GP131-TEE_GetOperationInfo-describe",
    "operation-copy-success": "GP131-TEE_CopyOperation-copy_state_and_keys",
    "operation-copy-unkeyed": "GP131-TEE_CopyOperation-copy_state_and_keys",
    "digest-short-buffer": "GP131-TEE_DigestDoFinal-short_nonxof",
    "digest-final-hash": "GP131-TEE_DigestDoFinal-final_hash",
    "digest-extract": "GP131-TEE_DigestExtract-extract_stream",
    "operation-reset-keyed": "GP131-TEE_ResetOperation-reset_preserves_keys",
    "object-info-initial": "GP131-TEE_GetObjectInfo1-transient_information",
    "allocate-initial": "GP131-TEE_AllocateTransientObject-allocate_initial_state",
    "operation-info-multiple-short": "GP131-TEE_GetOperationInfoMultiple-short_structure",
    "operation-info-multiple-full": "GP131-TEE_GetOperationInfoMultiple-describe_all_keys",
    "populate-copy": "GP131-TEE_PopulateTransientObject-populate_copies_material",
    "operation-clear-key": "GP131-TEE_SetOperationKey-clear_key",
    "digest-accumulate": "GP131-TEE_DigestUpdate-accumulate",
}

COPY_MATERIAL_DERIVED = "DERIVED-GP131-TEE_CopyObjectAttributes1-material_after_source_free"
COPY_MATERIAL_ANCHORS = [
    "GP131-TEE_CopyObjectAttributes1-copy_independent_material",
    "GP131-TEE_PopulateTransientObject-populate_copies_material",
]


def compile_copy_material_derived(catalog_path: Path, source_case_id: str | None,
                                  inputs: dict[int, dict], names: dict[str, int],
                                  policy: dict, source_name: str | None,
                                  destination_name: str | None) -> dict:
    """A scoped inference from GP §5.6.6 and §5.6.4, not source-card completion."""
    if source_case_id != COPY_MATERIAL_DERIVED:
        raise model_adapter.ModelError("copy-material-derived needs its reviewed derived ID")
    if (policy.get("handle") != "require-bound" or
            not isinstance(source_name, str) or source_name not in names or
            not isinstance(destination_name, str) or destination_name not in names or
            source_name == destination_name):
        raise model_adapter.ModelError("copy-material-derived needs distinct bound source/destination")
    source_slot, destination_slot = names[source_name], names[destination_name]
    if len(inputs) != 6 or {step["op"] for step in inputs.values()} != {
            "alloc", "populate", "copy_attrs", "free", "get_attr"}:
        raise model_adapter.ModelError("copy-material-derived requires six reviewed API candidates")
    has = lambda op, slot: any(step["op"] == op and step.get("slot") == slot
                               for step in inputs.values())
    if (not has("alloc", source_slot) or not has("alloc", destination_slot)
            or not has("populate", source_slot) or not has("free", source_slot)
            or not has("get_attr", destination_slot)
            or not any(step["op"] == "copy_attrs" and step["slot"] == destination_slot
                       and step["src_slot"] == source_slot for step in inputs.values())):
        raise model_adapter.ModelError("copy-material-derived fixture lacks required source/destination calls")
    catalog = json.loads(catalog_path.read_text(), object_pairs_hook=unique_object)
    mapping = json.loads(catalog_path.with_name("source-card-map.json").read_text(),
                         object_pairs_hook=unique_object)
    cards = {card["id"]: card for card in catalog["cards"]}
    records = {record["source_id"]: record for record in mapping["records"]}
    if any(anchor not in cards or anchor not in records for anchor in COPY_MATERIAL_ANCHORS):
        raise model_adapter.ModelError("derived GP premise cards are missing")
    return {
        "status": "partial_binding", "template": "derived_relation",
        "api": "TEE_CopyObjectAttributes1", "instance_id": COPY_MATERIAL_DERIVED,
        "source_case_id": COPY_MATERIAL_DERIVED,
        "source_case_ids": COPY_MATERIAL_ANCHORS,
        "source_semantic_hashes": {
            anchor: records[anchor]["legacy_semantic_sha256"]
            for anchor in COPY_MATERIAL_ANCHORS},
        "catalog_file": str(catalog_path.resolve()),
        "catalog_sha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
        "actor_slot": source_slot, "actor_binding": source_name,
        "watched_slot": destination_slot, "watched_binding": destination_name,
        "scope": {
            "fixture": "initialized AES-128 source copied into uninitialized AES-128 destination, then source freed",
            "observed_projection": "Copy SUCCESS and destination GetObjectBufferAttribute exact original 16-byte SECRET_VALUE after source free",
            "inference": "GP §5.6.6 destination effect equals Populate using source attributes; GP §5.6.4 Populate copies attributes",
            "not_covered": ["full unstructured CopyObjectAttributes1 material card",
                            "other object types", "persistent source", "other source mutations"],
        },
    }
SOURCE_PANIC_CARD_BY_GOAL = {
    "generate-key-repeated": "GP131-TEE_GenerateKey-not_uninitialized_transient",
    "generate-key-oversized": "GP131-TEE_GenerateKey-unsupported_or_excessive_keysize",
    "operation-reset-unkeyed": "GP131-TEE_ResetOperation-invalid_or_key_unset",
}


def compile_model_free_requirement(catalog_path: Path, goal: str,
                                   source_case_id: str | None,
                                   inputs: dict[int, dict], names: dict[str, int],
                                   policy: dict, actor_name: str | None,
                                   watched_name: str | None) -> dict:
    """Bind a PDF-reviewed clause to a finite, public-observation fixture.

    The GP card supplies the contract. The Maude target merely selects calls;
    correctness is checked independently on the actual OP-TEE observations.
    """
    catalog = json.loads(catalog_path.read_text(), object_pairs_hook=unique_object)
    mapping = json.loads(catalog_path.with_name("source-card-map.json").read_text(),
                         object_pairs_hook=unique_object)
    cards = {item["id"]: item for item in catalog["cards"]}
    records = {item["source_id"]: item for item in mapping["records"]}
    if source_case_id not in cards or source_case_id not in records:
        raise model_adapter.ModelError("unreviewed source-backed card")
    card, record = cards[source_case_id], records[source_case_id]
    if card.get("formalized") is not True or record.get("collection") != "cards":
        raise model_adapter.ModelError("selected GP card has not been structured")
    if policy.get("handle") != "require-bound":
        raise model_adapter.ModelError(f"{goal} requires handle=require-bound")

    base = {
        "status": "partial_binding", "template": record["template_ref"],
        "api": card["function"], "instance_id": record["instance_id"],
        "source_case_id": source_case_id,
        "case_semantic_sha256": record["legacy_semantic_sha256"],
        "catalog_file": str(catalog_path.resolve()),
        "catalog_sha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
        "source": card["source"],
    }
    if goal == "copy-attributes":
        branch = COPY_ATTRIBUTE_BRANCHES.get(source_case_id)
        if branch is None or card["function"] != "TEE_CopyObjectAttributes1":
            raise model_adapter.ModelError("CopyObjectAttributes1 needs one reviewed branch card")
        if (not isinstance(actor_name, str) or not isinstance(watched_name, str)
                or actor_name == watched_name or actor_name not in names
                or watched_name not in names):
            raise model_adapter.ModelError("copy-attributes needs distinct --actor-binding dest and --watch-binding src")
        dest, source = names[actor_name], names[watched_name]
        if not all(any(action["op"] == "alloc" and action["slot"] == slot
                       for action in inputs.values()) for slot in (dest, source)):
            raise model_adapter.ModelError("CopyObjectAttributes1 requires both allocated object bindings")
        if not any(action["op"] == "copy_attrs" and action["slot"] == dest
                   and action["src_slot"] == source for action in inputs.values()):
            raise model_adapter.ModelError("Profile lacks selected CopyObjectAttributes1 call")
        if any(action["op"] not in {"alloc", "info", "restrict", "reset", "free", "populate", "copy_attrs"}
               for action in inputs.values()):
            raise model_adapter.ModelError("copy-attributes fixture permits only object APIs")
        return {**base, "branch": branch, "source_slot": source,
                "dest_slot": dest, "watched_slot": source, "actor_slot": dest,
                "source_binding": watched_name, "dest_binding": actor_name,
                "scope": {"fixture": "two distinct AES transient objects in normal storage",
                          "observed_projection": "Copy response, TA terminal status, and public object info",
                          "not_covered": ["secret attribute byte equality", "non-AES compatible subtypes",
                                          "persistent source", "storage faults", "attribute independence"]}}
    if goal == "operation-null-noop":
        if (source_case_id != OPERATION_NULL_CARD
                or card["function"] != "TEE_FreeOperation"
                or actor_name is not None or not isinstance(watched_name, str)
                or watched_name not in names):
            raise model_adapter.ModelError("operation-null-noop requires FreeOperation card and --watch-binding")
        watch = names[watched_name]
        if (not any(action["op"] == "op_alloc" and action["slot"] == watch for action in inputs.values())
                or not any(action["op"] == "op_info" and action["slot"] == watch for action in inputs.values())
                or not any(action["op"] == "op_free" and action["slot"] == -1 for action in inputs.values())):
            raise model_adapter.ModelError("Profile needs operation allocation, Info and FreeOperation(NULL)")
        if any(action["op"] not in {"op_alloc", "op_info", "op_free"} for action in inputs.values()):
            raise model_adapter.ModelError("operation-null-noop fixture permits only operation lifecycle APIs")
        return {**base, "watched_slot": watch, "watched_binding": watched_name,
                "scope": {"fixture": "one live AES operation in normal environment",
                          "observed_projection": "void return and GP-defined public GetOperationInfo fields; unset AES-CBC keySize excluded",
                          "not_covered": ["private allocation state", "unobserved global state",
                                          "unset AES-CBC keySize is unspecified"]}}
    if goal == "operation-same-key":
        if (source_case_id != SAME_KEY_CARD or card["function"] != "TEE_SetOperationKey2"
                or not isinstance(watched_name, str) or not isinstance(actor_name, str)
                or watched_name not in names or actor_name not in names):
            raise model_adapter.ModelError("operation-same-key requires an XTS operation and one key binding")
        watch, key = names[watched_name], names[actor_name]
        if (not any(action["op"] == "op_alloc" and action["slot"] == watch
                    and action["algorithm"] == 0x10000410 and action["bits"] == 256
                    for action in inputs.values())
                or not any(action["op"] == "alloc" and action["slot"] == key
                           and action["bits"] == 128 for action in inputs.values())
                or not any(action["op"] == "populate" and action["slot"] == key
                           for action in inputs.values())
                or not any(action["op"] == "op_set_key2" and action["slot"] == watch
                           and action["key1_slot"] == key and action["key2_slot"] == key
                           for action in inputs.values())):
            raise model_adapter.ModelError("Profile lacks reviewed populated same-object XTS fixture")
        return {**base, "watched_slot": watch, "actor_slot": key,
                "watched_binding": watched_name, "actor_binding": actor_name,
                "scope": {"fixture": "AES-XTS-256 operation and one initialized AES-128 object used twice",
                          "observed_projection": "SetOperationKey2 raw TEE_ERROR_SECURITY return",
                          "not_covered": ["distinct equal-material keys", "SM2_KEP", "backward-compatible pre-v1.2 TAs"]}}
    if goal in {"operation-copy-incompatible", "operation-copy-oversize"}:
        if (source_case_id != COPY_OPERATION_INCOMPATIBLE_CARD
                or card["function"] != "TEE_CopyOperation"
                or not isinstance(watched_name, str) or not isinstance(actor_name, str)
                or watched_name not in names or actor_name not in names
                or watched_name == actor_name):
            raise model_adapter.ModelError("CopyOperation incompatibility requires dst/source bindings")
        dst, src = names[watched_name], names[actor_name]
        dst_ops = [action for action in inputs.values()
                   if action["op"] == "op_alloc" and action["slot"] == dst]
        src_ops = [action for action in inputs.values()
                   if action["op"] == "op_alloc" and action["slot"] == src]
        if (not dst_ops or not src_ops
                or not any(action["op"] == "op_copy" and action["slot"] == dst
                           and action["src_slot"] == src for action in inputs.values())):
            raise model_adapter.ModelError("Profile lacks two allocated operations and selected CopyOperation")
        if goal == "operation-copy-incompatible":
            if not any(d["algorithm"] == s["algorithm"] == 0x10000110
                       and d["bits"] == s["bits"] == 128 and d["mode"] != s["mode"]
                       for d in dst_ops for s in src_ops):
                raise model_adapter.ModelError("mode-mismatch fixture needs opposite AES-CBC modes")
            reason = "mode_mismatch"
        else:
            if (not any(d["algorithm"] == s["algorithm"] == 0x10000110
                        and d["mode"] == s["mode"] and d["bits"] == 128 and s["bits"] == 256
                        for d in dst_ops for s in src_ops)
                    or not any(action["op"] == "op_set_key" and action["slot"] == src
                               for action in inputs.values())):
                raise model_adapter.ModelError("oversize fixture needs keyed 256-bit source and 128-bit destination")
            reason = "source_key_exceeds_destination_max"
        return {**base, "watched_slot": dst, "actor_slot": src,
                "watched_binding": watched_name, "actor_binding": actor_name,
                "reason": reason,
                "scope": {"fixture": f"two live AES-CBC operations with {reason}",
                          "observed_projection": "raw CopyOperation TA terminal event",
                          "not_covered": ["other incompatible algorithms", "cryptographic hardware failures"]}}
    if goal in SOURCE_PANIC_CARD_BY_GOAL:
        if source_case_id != SOURCE_PANIC_CARD_BY_GOAL[goal] or actor_name is not None:
            raise model_adapter.ModelError(f"{goal}: wrong GP card or unexpected actor binding")
        if not isinstance(watched_name, str) or watched_name not in names:
            raise model_adapter.ModelError(f"{goal}: --watch-binding must name the live output")
        watch = names[watched_name]
        if goal == "generate-key-repeated":
            valid = (any(a["op"] == "alloc" and a["slot"] == watch
                         and a["object_type"] == model_adapter.AES_TYPE and a["bits"] == 128
                         for a in inputs.values())
                     and any(a["op"] == "generate_key" and a["slot"] == watch
                             and a["bits"] == 128 for a in inputs.values())
                     and {a["op"] for a in inputs.values()} <= {"alloc", "generate_key"})
        elif goal == "generate-key-oversized":
            valid = (any(a["op"] == "alloc" and a["slot"] == watch
                         and a["object_type"] == model_adapter.AES_TYPE and a["bits"] == 128
                         for a in inputs.values())
                     and any(a["op"] == "generate_key" and a["slot"] == watch
                             and a["bits"] == 256 for a in inputs.values())
                     and {a["op"] for a in inputs.values()} <= {"alloc", "generate_key"})
        elif goal == "operation-reset-unkeyed":
            valid = (any(a["op"] == "op_alloc" and a["slot"] == watch
                         and a["algorithm"] == 0x10000110 and a["mode"] == 0
                         and a["bits"] == 128 for a in inputs.values())
                     and any(a["op"] == "op_reset" and a["slot"] == watch
                             for a in inputs.values())
                     and {a["op"] for a in inputs.values()} <= {"op_alloc", "op_reset"})
        if not valid:
            raise model_adapter.ModelError(f"{goal}: Profile lacks the isolated GP fixture")
        registry = json.loads(catalog_path.with_name("objective-bindings.json").read_text(),
                              object_pairs_hook=unique_object)
        matches = [item for item in registry["bindings"]
                   if item.get("goal_family") == goal and item.get("card_id") == source_case_id]
        if len(matches) != 1 or not isinstance(matches[0].get("scope"), dict):
            raise model_adapter.ModelError(f"{goal}: missing reviewed objective scope")
        return {**base, "watched_slot": watch, "watched_binding": watched_name,
                "scope": matches[0]["scope"]}
    if goal in {"operation-clear-key", "digest-accumulate"}:
        if source_case_id != MODEL_FREE_CARD_BY_GOAL[goal]:
            raise model_adapter.ModelError(f"{goal}: wrong GP source card")
        if not isinstance(watched_name, str) or watched_name not in names:
            raise model_adapter.ModelError(f"{goal}: watched operation binding required")
        watch = names[watched_name]
        actor = None
        if goal == "operation-clear-key":
            if (not isinstance(actor_name, str) or actor_name not in names
                    or actor_name == watched_name):
                raise model_adapter.ModelError("operation-clear-key: distinct key binding required")
            actor = names[actor_name]
            valid = (
                len(inputs) == 6 and
                {a["op"] for a in inputs.values()} ==
                    {"alloc", "populate", "op_alloc", "op_set_key", "op_info_multiple"} and
                any(a["op"] == "alloc" and a["slot"] == actor and
                    a["object_type"] == model_adapter.AES_TYPE and a["bits"] == 128
                    for a in inputs.values()) and
                any(a["op"] == "populate" and a["slot"] == actor and
                    len(bytes.fromhex(a["key_hex"])) == 16 for a in inputs.values()) and
                any(a["op"] == "op_alloc" and a["slot"] == watch and
                    a["algorithm"] == 0x10000110 and a["mode"] == 0 and
                    a["bits"] == 128 for a in inputs.values()) and
                {a["key_slot"] for a in inputs.values()
                 if a["op"] == "op_set_key" and a["slot"] == watch} == {actor, -1} and
                any(a["op"] == "op_info_multiple" and a["slot"] == watch and
                    a.get("operation_size") == 40 for a in inputs.values()))
        else:
            if actor_name is not None:
                raise model_adapter.ModelError("digest-accumulate: actor binding is not used")
            valid = (
                len(inputs) == 4 and
                any(a["op"] == "op_alloc" and a["slot"] == watch and
                    a["algorithm"] == 0x50000004 and a["mode"] == 5 and
                    a["bits"] == 0 for a in inputs.values()) and
                {a["data_hex"] for a in inputs.values()
                 if a["op"] == "digest_update" and a["slot"] == watch} ==
                    {"6162", "6364"} and
                any(a["op"] == "digest_final" and a["slot"] == watch and
                    a["data_hex"] == "" and a["hash_capacity"] == 32
                    for a in inputs.values()) and
                {a["op"] for a in inputs.values()} ==
                    {"op_alloc", "digest_update", "digest_final"})
        if not valid:
            raise model_adapter.ModelError(f"{goal}: Profile lacks the reviewed GP fixture")
        registry = json.loads(catalog_path.with_name("objective-bindings.json").read_text(),
                              object_pairs_hook=unique_object)
        matches = [item for item in registry["bindings"]
                   if item.get("goal_family") == goal and item.get("card_id") == source_case_id]
        if len(matches) != 1 or not isinstance(matches[0].get("scope"), dict):
            raise model_adapter.ModelError(f"{goal}: missing reviewed objective scope")
        return {**base, "watched_slot": watch, "watched_binding": watched_name,
                **({"actor_slot": actor, "actor_binding": actor_name}
                   if actor is not None else {}), "scope": matches[0]["scope"]}
    if goal in MODEL_FREE_CARD_BY_GOAL:
        if source_case_id != MODEL_FREE_CARD_BY_GOAL[goal]:
            raise model_adapter.ModelError(f"{goal}: wrong reviewed GP card")
        if not isinstance(watched_name, str) or watched_name not in names:
            raise model_adapter.ModelError(f"{goal}: --watch-binding must name a profile handle")
        watch = names[watched_name]
        actor = None
        if goal in {"operation-copy-success", "operation-copy-unkeyed"}:
            if (not isinstance(actor_name, str) or actor_name not in names
                    or actor_name == watched_name):
                raise model_adapter.ModelError(f"{goal}: distinct --actor-binding required")
            actor = names[actor_name]
        elif actor_name is not None:
            raise model_adapter.ModelError(f"{goal}: --actor-binding is not used")
        has = lambda op, slot: any(a["op"] == op and a.get("slot") == slot for a in inputs.values())
        if goal == "close-null":
            valid = has("alloc", watch) and has("info", watch) and has("close_object", -1)
        elif goal == "generate-key":
            valid = (any(a["op"] == "alloc" and a["slot"] == watch
                         and a["object_type"] == model_adapter.AES_TYPE and a["bits"] == 128
                         for a in inputs.values())
                     and any(a["op"] == "generate_key" and a["slot"] == watch
                             and a["bits"] == 128 for a in inputs.values()))
        elif goal == "operation-info-initial":
            valid = has("op_alloc", watch) and has("op_info", watch)
        elif goal == "operation-info-multiple-short":
            valid = (has("op_alloc", watch) and any(a["op"] == "op_info_multiple"
                     and a["slot"] == watch and a.get("operation_size") in {0, 32}
                     for a in inputs.values()))
        elif goal == "operation-info-multiple-full":
            valid = (has("op_alloc", watch) and any(a["op"] == "op_info_multiple"
                     and a["slot"] == watch and a.get("operation_size") in {40, 48}
                     for a in inputs.values()))
        elif goal in {"object-info-initial", "allocate-initial"}:
            valid = (has("info", watch) and
                     any(a["op"] == "alloc" and a["slot"] == watch
                         and a["object_type"] == model_adapter.AES_TYPE
                         and a["bits"] in {128, 192, 256} for a in inputs.values()))
        elif goal in {"operation-copy-success", "operation-copy-unkeyed"}:
            op_allocs = [a for a in inputs.values() if a["op"] == "op_alloc"
                         and a["slot"] in {watch, actor}]
            valid = (len({a["slot"] for a in op_allocs}) == 2
                     and has("op_info", watch) and has("op_info", actor)
                     and (goal == "operation-copy-unkeyed" or has("op_set_key", actor))
                     and any(a["op"] == "op_copy" and a["slot"] == watch
                             and a["src_slot"] == actor for a in inputs.values()))
        elif goal in {"digest-short-buffer", "digest-final-hash"}:
            valid = (any(a["op"] == "op_alloc" and a["slot"] == watch
                         and a["algorithm"] == 0x50000004 and a["mode"] == 5
                         for a in inputs.values())
                     and any(a["op"] == "digest_final" and a["slot"] == watch
                             and a["hash_capacity"] < 32 for a in inputs.values())
                     and any(a["op"] == "digest_final" and a["slot"] == watch
                             and a["hash_capacity"] >= 32 for a in inputs.values()))
        elif goal == "digest-extract":
            valid = (any(a["op"] == "op_alloc" and a["slot"] == watch
                         and a["algorithm"] == 0x50000004 and a["mode"] == 5
                         and a["bits"] == 0 for a in inputs.values())
                     and any(a["op"] == "digest_extract" and a["slot"] == watch
                             and a["hash_capacity"] in {32, 64} for a in inputs.values())
                     and {a["op"] for a in inputs.values()} <=
                         {"op_alloc", "digest_extract"})
        elif goal == "populate-copy":
            valid = (any(a["op"] == "alloc" and a["slot"] == watch
                         and a["object_type"] == model_adapter.AES_TYPE and a["bits"] == 128
                         for a in inputs.values())
                     and any(a["op"] == "populate" and a["slot"] == watch
                             and a.get("source_action") == "overwrite_release"
                             and len(bytes.fromhex(a["key_hex"])) == 16
                             for a in inputs.values())
                     and any(a["op"] == "get_attr" and a["slot"] == watch
                             and a.get("attribute_id") == 0xC0000000
                             for a in inputs.values()))
        else:
            valid = (has("op_alloc", watch) and has("op_set_key", watch)
                     and has("op_info", watch) and has("op_reset", watch))
        if not valid:
            raise model_adapter.ModelError(f"{goal}: Profile lacks the reviewed public fixture")
        scope = {
            "close-null": ("live AES-128 object and NULL Close", "void return and six public object-info fields", ["private global state"]),
            "generate-key": ("fresh AES-128 object and keySize 128", "GenerateKey return only", ["random key bytes", "post-generation symbolic object size"]),
            "operation-info-initial": ("fresh AES-CBC or AES-XTS operation", "defined GetOperationInfo allocation/class/usage/flag fields and AES-XTS multi-key keySize=0", ["undefined cipher digestLength", "unset AES-CBC single-key keySize", "non-AES algorithms"]),
            "operation-copy-success": ("compatible keyed AES-CBC operations", "void return and defined operation metadata", ["secret key-byte equality"]),
            "operation-copy-unkeyed": ("compatible unkeyed AES-CBC operations", "void return and defined operation metadata excluding unset single-key GetOperationInfo.keySize", ["key material copy", "clearing a previously keyed destination", "unset AES-CBC keySize"]),
            "digest-short-buffer": ("SHA-256 with short capacity and sufficient retry", "SHORT_BUFFER, required length and retry", ["other digest algorithms"]),
            "digest-final-hash": ("SHA-256 with short capacity and sufficient retry", "success and independent SHA-256 bytes", ["post-final reset state"]),
            "digest-extract": ("initial SHA-256 operation and 32/64-byte output buffer", "SUCCESS, hashLen and exact SHA-256 of empty input", ["prior Update", "subsequent extraction", "extracting state metadata", "other digest algorithms"]),
            "operation-reset-keyed": ("keyed AES-CBC operation", "void reset and defined public operation metadata", ["secret key-byte equality"]),
            "object-info-initial": ("fresh AES transient object", "six public object-info fields and low seven usage bits", ["handleFlags", "high usage bits"]),
            "allocate-initial": ("fresh AES transient object", "allocation success, objectSize zero and low seven usage bits", ["handleFlags", "high usage bits"]),
            "operation-info-multiple-short": ("fresh AES-CBC or AES-XTS operation and output capacity 0 or 32", "SHORT_BUFFER and required operationSize", ["undefined output bytes on SHORT_BUFFER"]),
            "operation-info-multiple-full": ("fresh AES-CBC or AES-XTS operation and exact output capacity", "TEE_SUCCESS and defined operation information fields", ["other operation classes", "trailing output capacity canary"]),
            "populate-copy": ("AES-128 transient object with caller attribute buffers overwritten and released after Populate", "Populate result and later exact secret attribute bytes and length", ["other object types", "other attributes", "persistent objects", "no mutation/release partition"]),
        }[goal]
        return {**base, "watched_slot": watch, "watched_binding": watched_name,
                **({"actor_slot": actor, "actor_binding": actor_name} if actor is not None else {}),
                "scope": {"fixture": scope[0], "observed_projection": scope[1], "not_covered": scope[2]}}
    raise model_adapter.ModelError(f"unsupported model-free requirement goal: {goal}")


POPULATE_STATE_CASE = "GP131-TEE_PopulateTransientObject-populate_copies_material"
POPULATE_DUPLICATE_CASE = "GP131-TEE_PopulateTransientObject-not_uninitialized_transient"
POPULATE_SOURCES = {
    RESET_SOURCE_CASE: ("TEE_ResetTransientObject", "state_transition", RESET_SEMANTIC_SHA256),
    POPULATE_STATE_CASE: ("TEE_PopulateTransientObject", "state_transition", "fbf643e50e0b166d2805f7916c60d94c9092735f89fac3b1a66ea404124af7fc"),
    POPULATE_DUPLICATE_CASE: ("TEE_PopulateTransientObject", "terminal_response", "04379b975f8b0f9c69c57ea651e43f975f0ae109d5bad73d3bac0b6a0547024a"),
}


def compile_populate_requirement(catalog_path: Path, goal: str, source_case_id: str | None,
                                 usage_bit: int | None, inputs: dict[int, dict], names: dict[str, int],
                                 policy: dict, watched_name: str | None) -> dict:
    """Bind initialized AES lifecycle/duplicate-init partitions, not all attributes."""
    lifecycle = goal == "populate-lifecycle"
    primary = RESET_SOURCE_CASE if lifecycle else POPULATE_DUPLICATE_CASE
    if source_case_id != primary:
        raise model_adapter.ModelError(f"{goal} requires --requirement-case {primary}")
    if not isinstance(watched_name, str) or watched_name not in names:
        raise model_adapter.ModelError("Populate goals require an explicit --watch-binding from the Profile")
    slot = names[watched_name]
    if {a["slot"] for a in inputs.values()} != {slot} or policy.get("handle") != "require-bound":
        raise model_adapter.ModelError("Populate goals require one named non-NULL object and handle=require-bound")
    if lifecycle and (type(usage_bit) is not int or usage_bit not in (1, 2, 4, 8, 16, 32, 64)):
        raise model_adapter.ModelError("populate-lifecycle requires one GP-defined --usage-bit")
    if not lifecycle and usage_bit is not None:
        raise model_adapter.ModelError("populate-twice does not take --usage-bit")
    for action in inputs.values():
        if action["op"] not in {"alloc", "info", "restrict", "reset", "free", "populate"} or "usage_ref" in action:
            raise model_adapter.ModelError("Populate goals support literal masks and the six declared transient APIs")
    capacities = [a["bits"] for a in inputs.values() if a["op"] == "alloc"]
    if any(len(a["key_hex"]) * 4 > cap for a in inputs.values()
           if a["op"] == "populate" for cap in capacities):
        raise model_adapter.ModelError("Populate lifecycle/duplicate fixtures require keys that fit every candidate allocation; use a separate panic objective for oversized attributes")
    catalog = load_requirement_catalog(catalog_path)
    if catalog.get("schema_version") != 2 or catalog.get("gp_version") != "1.3.1":
        raise model_adapter.ModelError("Populate bindings require the GP 1.3.1 schema-2 catalog")
    anchors = [primary, POPULATE_STATE_CASE]
    records, hashes = {}, {}
    for ident in anchors:
        api, _legacy_template, reviewed = POPULATE_SOURCES[ident]
        found = [(i, c) for i in catalog.get("obligation_instances", [])
                 for c in i.get("cases", []) if c.get("id") == ident]
        if len(found) != 1:
            raise model_adapter.ModelError("Populate source contract must occur exactly once")
        instance, case = found[0]
        if (instance.get("api") != api or case.get("api") != api
                or case.get("record_role") != "implementation_obligation"
                or "block" in str(case.get("formalization_status", "")).lower()
                or "block" in str(case.get("goal_binding", {}).get("status", "")).lower()):
            raise model_adapter.ModelError("invalid or blocked Populate source contract")
        keys = ("kind", "source", "precondition", "input_condition", "observe", "expect", "goal_template", "notes")
        if not all(k in case for k in keys):
            raise model_adapter.ModelError("Populate source has missing semantic fields")
        digest = hashlib.sha256(json.dumps({k: case[k] for k in keys}, sort_keys=True,
            separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        if digest != reviewed:
            raise model_adapter.ModelError("Populate source semantics changed; review before binding")
        records[ident] = (instance, case)
        hashes[ident] = digest
    instance, case = records[primary]
    binding = {
        "goal": goal, "template": instance["template_ref"], "api": instance["api"],
        "instance_id": instance["id"], "source_case_id": primary,
        "source_case_ids": anchors, "source_semantic_hashes": hashes,
        "case_semantic_sha256": hashes[primary], "source": case["source"],
        "catalog_file": str(catalog_path.resolve()), "catalog_sha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
        "status": "partial_binding", "watched_slot": slot, "watched_binding": watched_name,
        "scope": {"object": "AES transient containers, max 128/192/256 bits",
                  "attributes": "one explicit SECRET_VALUE of 16/24/32 bytes",
                  "environment": "normal", "usage_projection": "GP-defined bits, mask 0x7f",
                  "unsupported": ["memory zeroization", "attribute extraction/material equality", "handleFlags", "other object types", "full uint32_t usage"],
                  "source_case_coverage": "initialized Reset/repopulation partition" if lifecycle else "already initialized transient partition only; not invalid/persistent objects"},
        "exercise": ("successful first Populate; initialized pre-Info with selected bit clear; Reset; raw Info; different-key Populate; raw final Info, with early abnormal responses observed"
                     if lifecycle else "successful first Populate followed by a second Populate on the same allocation without Reset; observe raw response"),
        "assertion": ("normal Reset; empty metadata and restored usage; successful repopulation with supplied key size"
                      if lifecycle else "the duplicate Populate panics the TA, observed as TARGET_DEAD with TEE origin"),
    }
    if lifecycle:
        binding["usage_bit"] = usage_bit
    return binding


def compile_requirement(catalog_path: Path, source_case_id: str, usage_bit: int,
                        inputs: dict[int, dict]) -> dict:
    reset_binding = source_case_id == RESET_SOURCE_CASE
    if source_case_id not in USAGE_CASE_BINDINGS and not reset_binding:
        raise model_adapter.ModelError("this backend binds only the reviewed Restrict usage-bit cases and Reset material/rights case")
    if type(usage_bit) is not int or usage_bit not in (1, 2, 4, 8, 16, 32, 64):
        raise model_adapter.ModelError("--usage-bit must select one GP-defined bit: 1,2,4,8,16,32,64")
    catalog = load_requirement_catalog(catalog_path)
    if catalog.get("schema_version") != 2 or catalog.get("gp_version") != "1.3.1":
        raise model_adapter.ModelError("requirement binding requires normalized GP 1.3.1 catalog schema 2")
    found = [(i, c) for i in catalog.get("obligation_instances", []) for c in i.get("cases", [])
             if c.get("id") == source_case_id]
    if len(found) != 1:
        raise model_adapter.ModelError("source requirement case must occur exactly once in the catalog")
    instance, case = found[0]
    expected_api = "TEE_ResetTransientObject" if reset_binding else "TEE_RestrictObjectUsage1"
    if (instance.get("api") != expected_api
            or case.get("api") != expected_api):
        raise model_adapter.ModelError("source case is not bound to its reviewed state-transition API")
    if (case.get("record_role") != "implementation_obligation"
            or "block" in str(case.get("formalization_status", "")).lower()
            or "block" in str(case.get("goal_binding", {}).get("status", "")).lower()):
        raise model_adapter.ModelError("blocked or non-oracle source cases cannot be compiled")
    semantic_keys = ("kind", "source", "precondition", "input_condition", "observe", "expect", "goal_template", "notes")
    if not all(k in case for k in semantic_keys):
        raise model_adapter.ModelError("source case is missing reviewed semantic fields")
    semantic_hash = hashlib.sha256(json.dumps({k: case[k] for k in semantic_keys}, sort_keys=True,
        separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    old_bit, requested_bit, reviewed_hash = ((0, 1, RESET_SEMANTIC_SHA256) if reset_binding
                                            else USAGE_CASE_BINDINGS[source_case_id])
    if semantic_hash != reviewed_hash:
        raise model_adapter.ModelError("source contract changed; review its semantics before compiling this binding")
    slots = {a["slot"] for a in inputs.values()}
    if len(slots) != 1 or next(iter(slots)) < 0:
        raise model_adapter.ModelError("usage state backends currently support one named non-NULL object slot")
    allowed_ops = {"alloc", "info", "restrict", "reset"} if reset_binding else {"alloc", "info", "restrict"}
    for action in inputs.values():
        if action["op"] == "alloc" and action["bits"] != 128:
            raise model_adapter.ModelError("the reviewed usage fixture is limited to AES-128")
        if action["op"] not in allowed_ops:
            raise model_adapter.ModelError(f"candidate API outside the reviewed fixture: {sorted(allowed_ops)}")
        if action["op"] == "restrict" and "usage_ref" in action:
            raise model_adapter.ModelError("usage-transition currently requires explicit literal usage masks")
    binding = {
        "template": "state_transition", "api": instance["api"], "instance_id": instance["id"],
        "source_case_id": source_case_id, "usage_bit": usage_bit, "old_bit": old_bit,
        "requested_bit": requested_bit, "status": "partial_binding",
        "catalog_file": str(catalog_path.resolve()),
        "catalog_sha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
        "case_semantic_sha256": semantic_hash, "source": case["source"],
        "scope": {
            "object": "uninitialized AES-128 transient object", "handle_slots": sorted(slots),
            "environment": "normal", "usage_projection": "seven GP-defined bits, mask 0x7f",
            "observed_fields": ["objectType", "maxObjectSize", "objectSize", "objectUsage", "dataSize", "dataPosition"],
            "unsupported": ["initialized objects", "persistent objects", "attributes and key material", "handleFlags", "crash atomicity", "reserved usage bits"],
            "source_case_coverage": "partial; a scoped bit fixture does not discharge the whole source case",
        },
        "exercise": "same-slot successful pre-Info, requested-bit Restrict, then raw post-Info; Restrict error/Panic is also a completed observation",
        "assertion": "Restrict SUCCESS; post-Info SUCCESS; known usage bits equal before AND requested; five other observed metadata fields unchanged",
    }
    if reset_binding:
        binding.pop("old_bit")
        binding.pop("requested_bit")
        binding["exercise"] = "same-slot successful pre-Info with target usage bit clear, Reset, then raw post-Info; Reset Panic also completes the exercise"
        binding["assertion"] = "Reset returns void normally; post-Info SUCCESS; all seven defined usage bits are set; five other observed metadata fields unchanged"
        binding["scope"]["source_case_coverage"] = "partial; known-bit restoration on an already uninitialized object does not check initialized key destruction or full uint32_t usage"
    return binding
# GP signature metadata for APIs supported by this model/execution adapter.
# Input validation checks representation, not runtime success preconditions.
API_SIGNATURES = {
    "TEE_AllocateTransientObject": {
        "op": "alloc", "inputs": {"objectType": "type", "maxObjectSize": "bits"},
        "outputs": {"object": "object-handle", "result": "scalar"},
    },
    "TEE_GetObjectInfo1": {
        "op": "info", "inputs": {"object": "object-handle"},
        "outputs": {"objectInfo": "object-info", "result": "scalar"},
    },
    "TEE_RestrictObjectUsage1": {
        "op": "restrict", "inputs": {"object": "object-handle", "objectUsage": "usage"}, "outputs": {"result": "scalar"},
    },
    "TEE_ResetTransientObject": {"op": "reset", "inputs": {"object": "object-handle"}, "outputs": {}},
    "TEE_FreeTransientObject": {"op": "free", "inputs": {"object": "object-handle"}, "outputs": {}},
    "TEE_PopulateTransientObject": {"op": "populate", "inputs": {"object": "object-handle", "attrs": "aes-attributes"}, "outputs": {"result": "scalar"}},
    "TEE_GetObjectBufferAttribute": {"op": "get_attr", "inputs": {"object": "object-handle", "attributeID": "attribute-id"},
                                     "outputs": {"result": "scalar", "attribute": "bytes", "attributeLength": "output-length"}},
    "TEE_CopyObjectAttributes1": {
        "op": "copy_attrs", "inputs": {"destObject": "object-handle", "srcObject": "object-handle"},
        "outputs": {"result": "scalar"},
    },
    "TEE_AllocateOperation": {"op": "op_alloc", "inputs": {"algorithm": "algorithm", "mode": "mode", "maxKeySize": "bits"}, "outputs": {"operation": "operation-handle", "result": "scalar"}},
    "TEE_SetOperationKey": {"op": "op_set_key", "inputs": {"operation": "operation-handle", "key": "object-handle"}, "outputs": {"result": "scalar"}},
    "TEE_SetOperationKey2": {"op": "op_set_key2", "inputs": {"operation": "operation-handle", "key1": "object-handle", "key2": "object-handle"}, "outputs": {"result": "scalar"}},
    "TEE_GetOperationInfo": {"op": "op_info", "inputs": {"operation": "operation-handle"}, "outputs": {"operationInfo": "operation-info"}},
    "TEE_GetOperationInfoMultiple": {
        "op": "op_info_multiple", "inputs": {"operation": "operation-handle"},
        "optional_inputs": {"operationSize": "capacity-bytes"},
        "outputs": {"operationInfoMultiple": "operation-info", "operationSize": "output-length", "result": "scalar"},
    },
    "TEE_CopyOperation": {"op": "op_copy", "inputs": {"dstOperation": "operation-handle", "srcOperation": "operation-handle"}, "outputs": {}},
    "TEE_FreeOperation": {"op": "op_free", "inputs": {"operation": "operation-handle"}, "outputs": {}},
    "TEE_CloseObject": {"op": "close_object", "inputs": {"object": "object-handle"}, "outputs": {}},
    "TEE_GenerateKey": {"op": "generate_key", "inputs": {"object": "object-handle", "keySize": "bits"}, "outputs": {"result": "scalar"}},
    "TEE_ResetOperation": {"op": "op_reset", "inputs": {"operation": "operation-handle"}, "outputs": {}},
    "TEE_DigestUpdate": {"op": "digest_update", "inputs": {"operation": "operation-handle", "chunk": "hex-bytes"}, "outputs": {}},
    "TEE_DigestDoFinal": {"op": "digest_final", "inputs": {"operation": "operation-handle", "chunk": "hex-bytes", "hashLen": "capacity-bytes"},
                           "outputs": {"result": "scalar", "hashLen": "output-length", "hash": "bytes"}},
    "TEE_DigestExtract": {"op": "digest_extract", "inputs": {"operation": "operation-handle", "hashLen": "capacity-bytes"},
                           "outputs": {"result": "scalar", "hashLen": "output-length", "hash": "bytes"}},
}

ALGORITHM_CONSTANTS = {"TEE_ALG_AES_CBC_NOPAD": 0x10000110, "TEE_ALG_AES_XTS": 0x10000410,
                       "TEE_ALG_SHA256": 0x50000004}
MODE_CONSTANTS = {"TEE_MODE_ENCRYPT": 0, "TEE_MODE_DECRYPT": 1, "TEE_MODE_DIGEST": 5}
HANDLE_FIELDS = {"object": "slot", "operation": "slot", "key": "key_slot",
                 "key1": "key1_slot", "key2": "key2_slot", "dstOperation": "slot", "srcOperation": "src_slot",
                 "destObject": "slot", "srcObject": "src_slot"}


def unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for name, value in pairs:
        if name in result:
            raise model_adapter.ModelError(f"duplicate JSON field: {name}")
        result[name] = value
    return result


def compile_profile(raw: Any) -> tuple[dict, dict[int, dict], dict[str, int]]:
    """Validate a public Profile and lower named bindings to the shared CA/TA IR.

    Slots are an encoding of Profile names, never guessed handles. Output-only
    information is collected automatically. Named bindings currently support
    object handles, operation handles, and uint32 return codes; other binding
    kinds need adapters.
    """
    fields = {"version", "max_api_calls", "max_cases", "candidates"}
    if not isinstance(raw, dict) or set(raw) - {"environment"} not in (fields | {"binding_policy"}, fields | {"handle_policy"}):
        raise model_adapter.ModelError("Profile needs version, max_api_calls, max_cases, candidates and binding_policy (or legacy handle_policy)")
    raw = dict(raw)
    raw["environment"] = model_adapter.normalize_environment(raw.get("environment"))
    if "handle_policy" in raw:
        raw["binding_policy"] = {"default": "require-bound", "handle": raw.pop("handle_policy")}
    policy = raw["binding_policy"]
    if (not isinstance(policy, dict) or set(policy) != {"default", "handle"}
            or policy["default"] != "require-bound"
            or policy["handle"] not in ("live-or-null", "require-bound")):
        raise model_adapter.ModelError("binding_policy needs default=require-bound and handle=live-or-null or require-bound")
    if type(raw["version"]) is not int or raw["version"] != 1:
        raise model_adapter.ModelError("Profile version must be integer 1")
    if type(raw["max_api_calls"]) is not int or not 1 <= raw["max_api_calls"] <= 12:
        raise model_adapter.ModelError("max_api_calls must be an integer between 1 and 12")
    if type(raw["max_cases"]) is not int or raw["max_cases"] < 0:
        raise model_adapter.ModelError("max_cases must be nonnegative (0 exhausts the bounded domain)")
    candidates = raw["candidates"]
    if not isinstance(candidates, list) or not candidates:
        raise model_adapter.ModelError("candidates must be a nonempty array")
    slots: dict[str, int] = {}
    kinds: dict[str, str] = {}
    allocated_slots = 0

    def new_slot() -> int:
        nonlocal allocated_slots
        if allocated_slots >= model_adapter.HANDLE_SLOTS:
            raise model_adapter.ModelError(f"Profile exceeds {model_adapter.HANDLE_SLOTS} handle slots")
        slot = allocated_slots
        allocated_slots += 1
        return slot

    def named_slot(name: Any, kind: str) -> int:
        if not isinstance(name, str) or not name:
            raise model_adapter.ModelError("binding/ref names must be nonempty strings")
        if name in kinds and kinds[name] != kind:
            raise model_adapter.ModelError(f"binding {name!r} used as both {kinds[name]} and {kind}")
        kinds[name] = kind
        if name not in slots:
            slots[name] = new_slot()
        return slots[name]

    inputs = {}
    normalized = []
    seen = set()
    for code, candidate in enumerate(candidates, 1):
        if (not isinstance(candidate, dict) or not {"api", "args"} <= set(candidate)
                or not set(candidate) <= {"api", "args", "bind", "after"}):
            raise model_adapter.ModelError(f"candidate {code}: expected api, args and optional bind/after")
        api = candidate["api"]
        if not isinstance(api, str) or api not in API_SIGNATURES:
            raise model_adapter.ModelError(f"candidate {code}: unsupported API {api!r}")
        signature = API_SIGNATURES[api]
        after = candidate.get("after")
        if after is not None and (api != "TEE_PopulateTransientObject" or
                                  after != {"source_buffer": "overwrite_release"}):
            raise model_adapter.ModelError(
                f"candidate {code}: only Populate supports after.source_buffer=overwrite_release")
        args = candidate["args"]
        required = signature["inputs"]
        optional = signature.get("optional_inputs", {})
        if (not isinstance(args, dict) or not set(required) <= set(args)
                or not set(args) <= set(required) | set(optional)):
            raise model_adapter.ModelError(
                f"candidate {code}: {api} requires {list(required)}"
                + (f" and permits {list(optional)}" if optional else " exactly")
            )
        bindings = candidate.get("bind", {})
        if not isinstance(bindings, dict) or not set(bindings) <= set(signature["outputs"]):
            raise model_adapter.ModelError(f"candidate {code}: unsupported output binding for {api}")
        for output, name in bindings.items():
            if signature["outputs"][output] not in ("object-handle", "operation-handle", "scalar"):
                raise model_adapter.ModelError(
                    f"candidate {code}: named binding for {output} is not implemented; the output is still observed"
                )
            if not isinstance(name, str) or not name:
                raise model_adapter.ModelError("binding/ref names must be nonempty strings")
        step = {"op": signature["op"]}
        for name, kind in {**required, **optional}.items():
            if name not in args:
                continue
            value = args[name]
            if kind in ("object-handle", "operation-handle"):
                field = HANDLE_FIELDS[name]
                if value is None:
                    step[field] = -1
                elif isinstance(value, dict) and set(value) == {"ref"}:
                    step[field] = named_slot(value["ref"], kind)
                else:
                    raise model_adapter.ModelError(f"candidate {code}: {name} requires a ref or null")
            elif kind == "type":
                step["object_type"] = model_adapter.AES_TYPE if value == "TEE_TYPE_AES" else model_adapter.natural(value, name)
            elif kind == "bits":
                step["bits"] = model_adapter.natural(value, name)
            elif kind == "algorithm":
                step["algorithm"] = ALGORITHM_CONSTANTS[value] if isinstance(value, str) and value in ALGORITHM_CONSTANTS else model_adapter.natural(value, name)
            elif kind == "mode":
                step["mode"] = MODE_CONSTANTS[value] if isinstance(value, str) and value in MODE_CONSTANTS else model_adapter.natural(value, name)
            elif kind == "usage":
                if isinstance(value, dict) and set(value) == {"ref"}:
                    step["usage_ref"] = named_slot(value["ref"], "scalar")
                else:
                    step["usage"] = model_adapter.natural(value, name, KNOWN_USAGE_MASK)
            elif kind == "aes-attributes":
                if (not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict)
                        or set(value[0]) != {"id", "hex"} or value[0]["id"] != "TEE_ATTR_SECRET_VALUE"):
                    raise model_adapter.ModelError("Populate attrs requires [{id: TEE_ATTR_SECRET_VALUE, hex: explicit key bytes}]")
                step["key_hex"] = model_adapter.aes_key_hex(value[0]["hex"])
            elif kind == "attribute-id":
                if value != "TEE_ATTR_SECRET_VALUE":
                    raise model_adapter.ModelError("toy attribute retrieval supports TEE_ATTR_SECRET_VALUE")
                step["attribute_id"] = 0xC0000000
            elif kind == "hex-bytes":
                if (not isinstance(value, dict) or set(value) != {"hex"}
                        or not isinstance(value["hex"], str)
                        or len(value["hex"]) > 128 or len(value["hex"]) % 2
                        or re.fullmatch(r"[0-9a-fA-F]*", value["hex"]) is None):
                    raise model_adapter.ModelError(f"{name} requires {{hex: 0..64 bytes}}")
                step["data_hex"] = value["hex"].lower()
            elif kind == "capacity-bytes":
                # Resource bound of this toy interpreter, not an API success guard.
                if name == "hashLen":
                    step["hash_capacity"] = model_adapter.natural(value, name, 64)
                else:
                    step["operation_size"] = model_adapter.natural(
                        value, name, model_adapter.OP_INFO_CAPACITY_MAX)
        if step["op"] == "alloc":
            # An unnamed out parameter still needs private storage. It cannot
            # be referenced by the Profile, and shares no named binding.
            step["slot"] = named_slot(bindings["object"], "object-handle") if "object" in bindings else new_slot()
        if step["op"] == "op_alloc":
            step["slot"] = named_slot(bindings["operation"], "operation-handle") if "operation" in bindings else new_slot()
        if after is not None:
            step["source_action"] = after["source_buffer"]
        if "result" in bindings:
            step["result_slot"] = named_slot(bindings["result"], "scalar")
        model_adapter.step_term(step)
        # Canonical IR also identifies aliases such as uppercase/lowercase hex.
        key = json.dumps(step, sort_keys=True, separators=(",", ":"))
        if key in seen:
            raise model_adapter.ModelError(f"duplicate candidate call at index {code}")
        seen.add(key)
        normalized.append(dict(candidate))
        inputs[code] = step
    return {**raw, "candidates": normalized}, inputs, slots


def validate_domain(raw: Any) -> dict:
    return compile_profile(raw)[0]


def load_domain(path: Path) -> dict:
    return validate_domain(json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object))


def inputs_for(domain: dict) -> dict[int, dict]:
    return compile_profile(domain)[1]


def codes_term(codes: list[int] | tuple[int, ...]) -> str:
    result = "mbtCodesNil"
    for code in reversed(codes):
        if type(code) is not int or code < 1:
            raise model_adapter.ModelError(f"invalid candidate code: {code!r}")
        result = f"mbtCode({code}, {result})"
    return result


def blocked_term(blocked: list[tuple[int, ...]]) -> str:
    result = "mbtNoBlocked"
    for codes in reversed(blocked):
        result = f"mbtBlock({codes_term(codes)}, {result})"
    return result


def domain_term(domain: dict) -> str:
    result = "mbtNoCandidates"
    for code, candidate in reversed(list(inputs_for(domain).items())):
        result = f"mbtCandidate({code}, {model_adapter.step_term(candidate)}, {result})"
    return result


def policy_term(domain: dict) -> str:
    return "mbtLiveOrNull" if domain["binding_policy"]["handle"] == "live-or-null" else "mbtRequireBound"


def generation_term(domain: dict, blocked: str) -> str:
    return f"mbtGenerate({domain['max_api_calls']}, {domain_term(domain)}, {blocked}, {policy_term(domain)})"


def decode_codes(term: Any, candidate_count: int) -> tuple[int, ...]:
    codes = []
    while term != "mbtCodesNil":
        if not (isinstance(term, tuple) and term[0] == "mbtCode" and len(term[1]) == 2):
            raise model_adapter.ModelError("malformed generated input trace")
        code, term = term[1]
        if type(code) is not int or not 1 <= code <= candidate_count:
            raise model_adapter.ModelError(f"unknown generated candidate code: {code!r}")
        codes.append(code)
        if len(codes) > 32:
            raise model_adapter.ModelError("generated trace exceeds the replay limit")
    if not codes:
        raise model_adapter.ModelError("empty generated input trace")
    return tuple(codes)


def read_witness(stdout: str, candidate_count: int) -> tuple[tuple[int, ...], list[Any]] | None:
    """Read the Maude projection of the first target state on its counterexample."""
    results = list(re.finditer(r"(?m)^result [^:\n]+:\s*", stdout))
    if len(results) != 1:
        raise model_adapter.ModelError("expected exactly one projected modelCheck result")
    reader = model_adapter.TermReader(stdout[results[0].end():])
    result = reader.term()
    if reader.text[reader.offset:].strip() not in ("", "Bye."):
        raise model_adapter.ModelError("unexpected trailing data after projected modelCheck result")
    if result == "mbtExhausted":
        return None
    if not (isinstance(result, tuple) and result[0] == "mbtWitness" and len(result[1]) == 2):
        raise model_adapter.ModelError(f"modelCheck witness projection failed: {result!r}")
    codes, events = result[1]
    return decode_codes(codes, candidate_count), model_adapter.observation_list(events)


def case_kind(steps: list[dict], observations: list[dict]) -> str:
    if any(row["outcome"] == "panic" or row["api_result"] not in (None, 0) for row in observations):
        return "negative"
    if all(action["slot"] == -1 and action["op"] in ("free", "reset") for action in steps):
        return "noop"
    return "normal"


def audit_model_domain(maude: str, model_root: Path, evidence: Path,
                       preamble: list[str], domain: dict, timeout: int) -> dict:
    """A stuck internal GP configuration is a model gap, not test exhaustion.

    The generic engine deliberately terminates at checkpoints only. Therefore
    any irreducible mbtGenState reachable within the bounded input domain means
    some candidate history cannot complete in the GP model.

    Only this safety audit erases past observations and stored input history.
    With excludedInputs=mbtNoBlocked they do not control any future GP action,
    readiness test or call budget. All objects, bindings, current calls and
    candidate choices remain. LTL witness generation and replay retain history.
    """
    audit_module = [
        "omod MBT-TOY-DOMAIN-AUDIT is",
        "  pr MBT-TOY-GENERATOR .",
        "  var AUDIT-OBS : MbtObservation .",
        "  var AUDIT-TRACE : MbtTrace .",
        "  var AUDIT-CODE : Nat .",
        "  var AUDIT-CODES : MbtCodes .",
        "  eq < mbtRunner : MbtRunner | events : mbtEvent(AUDIT-OBS, AUDIT-TRACE) > =",
        "     < mbtRunner : MbtRunner | events : mbtNoEvents > .",
        "  eq < mbtGenerator : MbtGenerator | inputCodes : mbtCode(AUDIT-CODE, AUDIT-CODES) > =",
        "     < mbtGenerator : MbtGenerator | inputCodes : mbtCodesNil > .",
        "endom",
    ]
    query = (
        "search [1] in MBT-TOY-DOMAIN-AUDIT : "
        f"{generation_term(domain, 'mbtNoBlocked')} "
        "=>! mbtGenState(CFG:Configuration) ."
    )
    commands = "\n".join([*preamble, *audit_module, query, "quit"]) + "\n"
    command_file = evidence / "model-audit.maude"
    stdout_file, stderr_file = evidence / "model-audit.stdout.log", evidence / "model-audit.stderr.log"
    command_file.write_text(commands)
    try:
        process = subprocess.run(
            [maude, "-no-banner", "-no-advise", "-no-wrap", "-batch"],
            input=commands, cwd=model_root, env={**os.environ, "PWD": str(model_root)},
            text=True, capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as error:
        stdout_file.write_text(error.stdout.decode() if isinstance(error.stdout, bytes) else error.stdout or "")
        stderr_file.write_text(error.stderr.decode() if isinstance(error.stderr, bytes) else error.stderr or "")
        raise model_adapter.ModelError(f"bounded model-gap audit timed out after {timeout}s; no suite generated") from error
    stdout_file.write_text(process.stdout)
    stderr_file.write_text(process.stderr)
    diagnostics = re.findall(r"(?m)^(?:Warning|Error):.*$", process.stderr + "\n" + process.stdout)
    if process.returncode or diagnostics:
        raise model_adapter.ModelError(
            f"model-gap audit failed: {diagnostics[0] if diagnostics else process.returncode}; see {evidence}"
        )
    if re.search(r"(?m)^Solution\s+\d+", process.stdout):
        raise model_adapter.ModelError(
            f"candidate domain reaches an incomplete GP model state; model gap, not an OP-TEE failure (see {stdout_file})"
        )
    if not re.search(r"(?m)^No (?:solution|more solutions)\.\s*$", process.stdout):
        raise model_adapter.ModelError(f"model-gap audit did not establish bounded completion; see {stdout_file}")
    return {"status": "pass", "query": "no irreducible internal mbtGenState within candidate domain",
            "history_projection": "audit only: erase runner.events and generator.inputCodes; no blocked paths; preserve GP state, bindings, candidate choices and budget",
            "max_api_calls": domain["max_api_calls"], "candidate_count": len(domain["candidates"]),
            "command_file": str(command_file), "stdout_file": str(stdout_file), "stderr_file": str(stderr_file)}


def generate_suite(root: Path, output_dir: Path, domain: dict, goal: str,
                   max_cases: int | None = None, timeout: int = 180,
                   candidates_path: Path | None = None,
                   requirement_case: str | None = None, usage_bit: int | None = None,
                   catalog_path: Path | None = None, actor_api: str | None = None,
                   actor_binding: str | None = None, watched_binding: str | None = None) -> dict:
    domain = validate_domain(domain)
    if max_cases is not None:
        if type(max_cases) is not int or max_cases < 0:
            raise model_adapter.ModelError("max_cases override must be nonnegative")
        domain["max_cases"] = max_cases
    max_cases = domain["max_cases"]
    bound = domain["max_api_calls"]
    inputs = inputs_for(domain)
    goal_module, target_formula, target_predicate = GOALS[goal]
    binding = None
    objective_config = None
    if goal in ("usage-transition", "usage-reset"):
        if actor_api is not None or actor_binding is not None or watched_binding is not None:
            raise model_adapter.ModelError("actor/watch options require a contract goal family")
        if requirement_case is None or usage_bit is None:
            raise model_adapter.ModelError(f"{goal} requires --requirement-case and --usage-bit")
        binding = compile_requirement(catalog_path or root / "formal_model/driver/catalog/gp-requirements.json",
                                      requirement_case, usage_bit, inputs)
        expected_api = "TEE_ResetTransientObject" if goal == "usage-reset" else "TEE_RestrictObjectUsage1"
        if binding["api"] != expected_api:
            raise model_adapter.ModelError("goal family does not match the source-case API")
        args = str(usage_bit) if goal == "usage-reset" else f"{usage_bit}, {binding['old_bit']}, {binding['requested_bit']}"
        target_formula, target_predicate = f"{target_formula}({args})", f"{target_predicate}({args})"
    elif goal in ("populate-lifecycle", "populate-twice"):
        if actor_api is not None or actor_binding is not None:
            raise model_adapter.ModelError("Populate goals do not use actor options")
        if domain["environment"] != {"storage_status": ["normal"]}:
            raise model_adapter.ModelError("Populate contracts currently bind the normal environment only")
        binding = compile_populate_requirement(catalog_path or root / "formal_model/driver/catalog/gp-requirements.json",
            goal, requirement_case, usage_bit, inputs, compile_profile(domain)[2], domain["binding_policy"], watched_binding)
        args = str(binding["watched_slot"]) + (f", {usage_bit}" if goal == "populate-lifecycle" else "")
        target_formula, target_predicate = f"{target_formula}({args})", f"{target_predicate}({args})"
    elif goal in ("operation-key", "operation-key2", "operation-copy"):
        if any(x is not None for x in (requirement_case, usage_bit, catalog_path, actor_api, actor_binding)):
            raise model_adapter.ModelError("operation goals are structural exercise goals; source-case bindings are not claimed")
        _, _, names = compile_profile(domain)
        if not isinstance(watched_binding, str) or watched_binding not in names:
            raise model_adapter.ModelError("operation goals require --watch-binding naming an operation output")
        target_slot = names[watched_binding]
        if not any(a["op"] == "op_alloc" and a["slot"] == target_slot for a in inputs.values()):
            raise model_adapter.ModelError("the watched binding must have an AllocateOperation candidate")
        if domain["binding_policy"]["handle"] != "require-bound":
            raise model_adapter.ModelError("operation goals require handle=require-bound")
        target_formula, target_predicate = f"{target_formula}({target_slot})", f"{target_predicate}({target_slot})"
        objective_config = {"kind": "structural_exercise", "goal": goal, "target_slot": target_slot,
                            "target_binding": watched_binding,
                            "scope": "raw target response and post operation information; correctness by GP whole-trace membership; not full source-case completion"}
    elif goal in ("null-response", "null-noop", "object-independence"):
        binding = compile_contract_requirement(catalog_path or root / "formal_model/driver/catalog/gp-requirements.json",
            goal, requirement_case, usage_bit, inputs, compile_profile(domain)[2], domain["binding_policy"],
            actor_api, actor_binding, watched_binding)
        args = MODEL_API_NAMES[binding["api"]]
        if goal == "null-noop":
            args += f", {binding['watched_slot']}, {usage_bit}"
        elif goal == "object-independence":
            args += f", {binding['actor_slot']}, {binding['watched_slot']}, {usage_bit}"
        target_formula, target_predicate = f"{target_formula}({args})", f"{target_predicate}({args})"
    elif goal == "copy-material-derived":
        if usage_bit is not None or actor_api is not None:
            raise model_adapter.ModelError("copy-material-derived does not take usage-bit or actor-api")
        binding = compile_copy_material_derived(
            catalog_path or root / "formal_model/driver/catalog/gp-requirements.json",
            requirement_case, inputs, compile_profile(domain)[2],
            domain["binding_policy"], actor_binding, watched_binding)
        target_formula = f'{target_formula}({binding["actor_slot"]}, {binding["watched_slot"]})'
        target_predicate = f'{target_predicate}({binding["actor_slot"]}, {binding["watched_slot"]})'
    elif goal in ("copy-attributes", "operation-null-noop", "operation-same-key",
                  "operation-copy-incompatible", "operation-copy-oversize",
                  *MODEL_FREE_CARD_BY_GOAL, *SOURCE_PANIC_CARD_BY_GOAL):
        if usage_bit is not None or actor_api is not None:
            raise model_adapter.ModelError(f"{goal} does not accept usage-bit or actor-api")
        if goal == "digest-extract" and domain["max_api_calls"] != 2:
            raise model_adapter.ModelError("digest-extract binding covers one initial-state extraction only")
        binding = compile_model_free_requirement(
            catalog_path or root / "formal_model/driver/catalog/gp-requirements.json",
            goal, requirement_case, inputs, compile_profile(domain)[2],
            domain["binding_policy"], actor_binding, watched_binding)
        if goal == "copy-attributes":
            args = f'"{binding["branch"]}", {binding["source_slot"]}, {binding["dest_slot"]}'
        elif goal in {"operation-null-noop", "close-null", "generate-key",
                      "object-info-initial", "allocate-initial",
                      "operation-info-initial", "operation-reset-keyed",
                      "operation-info-multiple-short", "operation-info-multiple-full", "populate-copy",
                      "generate-key-repeated", "generate-key-oversized",
                      "operation-reset-unkeyed", "digest-accumulate"}:
            args = str(binding["watched_slot"])
        elif goal in {"digest-short-buffer", "digest-final-hash", "digest-extract"}:
            args = ""
        elif goal == "operation-clear-key":
            args = f'{binding["actor_slot"]}, {binding["watched_slot"]}'
        else:
            args = f'{binding["watched_slot"]}, {binding["actor_slot"]}'
        if args:
            target_formula, target_predicate = f"{target_formula}({args})", f"{target_predicate}({args})"
    elif any(x is not None for x in (requirement_case, usage_bit, catalog_path, actor_api, actor_binding, watched_binding)):
        raise model_adapter.ModelError("requirement options require a supported usage state goal")
    if binding is not None:
        effective_catalog = catalog_path or root / "formal_model/driver/catalog/gp-requirements.json"
        ident, bit, watch, actor = reviewed_objective_binding(
            root, effective_catalog, goal, binding, usage_bit)
        cards_for_objectives = json.loads(effective_catalog.read_text(), object_pairs_hook=unique_object)
        registry_path = root / "formal_model/driver/catalog/objective-bindings.json"
        registry_for_objectives = json.loads(registry_path.read_text(), object_pairs_hook=unique_object)
        generated_objectives = render_gp_objectives(cards_for_objectives, registry_for_objectives)
        gp_objectives_path = root / "formal_model/driver/maude/gp-objectives.maude"
        if not gp_objectives_path.exists() or gp_objectives_path.read_text() != generated_objectives:
            gp_objectives_path.write_text(generated_objectives)
        target_args = f'"{goal}", "{ident}", {bit}, {watch}, {actor}'
        target_formula = f"gpObjective({target_args})"
        target_predicate = f"gpTarget({target_args})"
        goal_module = "MBT-GP-OBJECTIVES"
    model_root, provenance = model_adapter.prepare_model(root)
    provenance["query"] = "LTL target witnesses over JSON-defined API choices; first matching prefix extracted in Maude"
    provenance["generator_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    goal_files = [
        root / "formal_model/driver/maude/mbt-checkpoint.maude",
        root / "formal_model/driver/maude/mbt-atoms.maude",
        root / "formal_model/driver/maude/mbt-objective.maude",
    ]
    if binding is not None:
        goal_files.extend([
            root / "formal_model/driver/maude/copy_attrs_goal.maude",
            root / "formal_model/driver/maude/crypto_null_goal.maude",
            root / "formal_model/driver/maude/object_additional_goal.maude",
            root / "formal_model/driver/maude/digest_goal.maude",
            root / "formal_model/driver/maude/digest_extract_goal.maude",
            root / "formal_model/driver/maude/reset_goal.maude",
            root / "formal_model/driver/maude/object_info_goal.maude",
            root / "formal_model/driver/maude/populate_copy_goal.maude",
            root / "formal_model/driver/maude/copy_material_goal.maude",
            root / "formal_model/driver/maude/source_panic_goal.maude",
            root / "formal_model/driver/maude/clear_key_goal.maude",
            root / "formal_model/driver/maude/digest_accumulate_goal.maude",
        ])
        goal_files.append(root / "formal_model/driver/maude/gp-objectives.maude")
    provenance["objective_module_files"] = [
        {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for path in goal_files
    ]
    domain_bytes = (json.dumps(domain, indent=2) + "\n").encode()
    provenance["effective_candidate_domain_sha256"] = hashlib.sha256(domain_bytes).hexdigest()
    if candidates_path is not None:
        provenance["candidate_source_file"] = str(candidates_path.resolve())
        provenance["candidate_source_sha256"] = hashlib.sha256(candidates_path.read_bytes()).hexdigest()
    maude = model_adapter.locate_maude(root)
    evidence = output_dir / "generation"
    evidence.mkdir(parents=True, exist_ok=True)
    (output_dir / "candidates.json").write_bytes(domain_bytes)
    preamble = [
        f'load "{model_root / "src/main.maude"}"',
        f'load "{root / "formal_model/driver/maude/toy-driver.maude"}"',
        *(f'load "{path}"' for path in goal_files),
        "set show command on .", "set print attribute off .", "set print color off .",
    ]
    if binding is not None or objective_config is not None:
        input_operator = {"usage-reset": "mbtResetInput", "usage-transition": "mbtRequirementInput",
                          "null-response": "mbtNullInput", "null-noop": "mbtNoopInput",
                          "object-independence": "mbtIsolationInput",
                          "populate-lifecycle": "mbtPopulateInput", "populate-twice": "mbtPopulateInput",
                          "operation-key": "mbtCryptoInput", "operation-key2": "mbtCryptoInput",
                          "operation-copy": "mbtCryptoInput",
                          "copy-attributes": "mbtCopyAttrsInput",
                          "operation-null-noop": "mbtOperationNullInput",
                          "operation-same-key": "mbtCryptoContractInput",
                          "operation-copy-incompatible": "mbtCryptoContractInput",
                          "operation-copy-oversize": "mbtCryptoContractInput",
                          "close-null": "mbtCloseInput",
                          "generate-key": "mbtGenerateInput",
                          "operation-info-initial": "mbtCryptoContractInput",
                          "operation-copy-success": "mbtCryptoContractInput",
                          "operation-copy-unkeyed": "mbtCryptoContractInput",
                          "digest-short-buffer": "mbtDigestInput",
                          "digest-final-hash": "mbtDigestInput",
                          "digest-extract": "mbtDigestInput",
                          "operation-reset-keyed": "mbtResetOpInput",
                          "object-info-initial": "mbtObjectInfoInitialInput",
                          "allocate-initial": "mbtObjectInfoInitialInput",
                          "operation-info-multiple-short": "mbtCryptoContractInput",
                          "operation-info-multiple-full": "mbtCryptoContractInput",
                          "populate-copy": "mbtPopulateCopyInput",
                          "copy-material-derived": "mbtCopyMaterialInput",
                          "generate-key-repeated": "mbtSourcePanicInput",
                          "generate-key-oversized": "mbtSourcePanicInput",
                          "operation-reset-unkeyed": "mbtSourcePanicInput",
                          "operation-clear-key": "mbtCKInput",
                          "digest-accumulate": "mbtDigestAccumInput"}[goal]
        profile_module = ["omod MBT-REQUIREMENT-PROFILE is", f"  pr {goal_module} ."]
        profile_module += [f"  eq {input_operator}({code}) = {model_adapter.step_term(action)} ."
                           for code, action in inputs.items()]
        profile_module.append("endom")
        profile_text = "\n".join(profile_module) + "\n"
        (evidence / "requirement-profile.maude").write_text(profile_text)
        if binding is not None:
            (output_dir / "requirement-binding.json").write_text(json.dumps(binding, indent=2) + "\n")
        preamble += profile_module
        goal_module = "MBT-REQUIREMENT-PROFILE"
    commands_path = evidence / "queries.maude"
    stdout_path, stderr_path = evidence / "stdout.log", evidence / "stderr.log"
    commands_path.write_text("\n".join(preamble) + "\n")
    stdout_path.write_text("")
    stderr_path.write_text("")
    (evidence / "summary.json").unlink(missing_ok=True)
    audit = audit_model_domain(maude, model_root, evidence, preamble, domain, timeout)
    blocked: list[tuple[int, ...]] = []
    cases, iterations = [], []
    exhausted = False
    try:
        while not max_cases or len(cases) < max_cases:
            query = (
                f"red in {goal_module} : mbtFindWitness(modelCheck("
                f"{generation_term(domain, blocked_term(blocked))}, "
                f"~ {target_formula}), {target_predicate}) ."
            )
            with commands_path.open("a") as stream:
                stream.write(query + "\n")
            command_text = "\n".join([*preamble, query, "quit"]) + "\n"
            try:
                process = subprocess.run(
                    [maude, "-no-banner", "-no-advise", "-no-wrap", "-batch"],
                    input=command_text, cwd=model_root, env={**os.environ, "PWD": str(model_root)},
                    text=True, capture_output=True, timeout=timeout, check=False,
                )
            except subprocess.TimeoutExpired as error:
                with stdout_path.open("a") as stream:
                    stream.write(error.stdout.decode() if isinstance(error.stdout, bytes) else error.stdout or "")
                raise model_adapter.ModelError(f"generation query timed out after {timeout}s; not exhausted") from error
            with stdout_path.open("a") as stream:
                stream.write(f"\n--- iteration {len(iterations) + 1}, blocked={len(blocked)}\n" + process.stdout)
            with stderr_path.open("a") as stream:
                stream.write(process.stderr)
            diagnostics = re.findall(r"(?m)^(?:Warning|Error):.*$", process.stderr + "\n" + process.stdout)
            if process.returncode or diagnostics:
                raise model_adapter.ModelError(
                    f"generation failed: {diagnostics[0] if diagnostics else process.returncode}; see {evidence}"
                )
            witness = read_witness(process.stdout, len(inputs))
            if witness is None:
                iterations.append({"iteration": len(iterations) + 1, "blocked_count": len(blocked), "result": "true"})
                exhausted = True
                break
            codes, observations = witness
            if codes in blocked:
                raise model_adapter.ModelError("blocked sequence was returned again")
            if len(codes) > bound or len(codes) != len(observations):
                raise model_adapter.ModelError("witness violates the call bound or has incomplete observations")
            steps = [dict(inputs[code]) for code in codes]
            projected = [model_adapter.serialize_observation(action, obs)
                         for action, obs in zip(steps, observations)]
            kind = case_kind(steps, projected)
            case_id = f"{kind}_{len(cases):03d}"
            new_case = {"id": case_id, "kind": kind, "steps": steps}
            if binding is not None:
                new_case["requirement_binding"] = binding
            cases.append(new_case)
            iterations.append({
                "iteration": len(iterations) + 1, "blocked_count": len(blocked),
                "result": "counterexample", "case": case_id,
                "input_codes": list(codes), "model_observations": projected,
            })
            blocked.append(codes)
    finally:
        with commands_path.open("a") as stream:
            stream.write("quit\n")
    report = {
        "method": "iterated LTL target-prefix witnesses over JSON API candidates",
        "query": f"~ {target_formula}", "target_formula": target_formula,
        "target_predicate": target_predicate, "formula_module": goal_module,
        "goal": goal, "max_api_calls": bound, "max_cases": max_cases or None,
        "candidate_count": len(inputs), "generated_cases": len(cases), "query_count": len(iterations),
        "exhausted_within_declared_domain": exhausted,
        "termination": "modelCheck_true" if exhausted else "max_cases",
        "model_gap_audit": audit,
        "provenance": provenance, "maude_binary": maude, "iterations": iterations,
    }
    if binding is not None:
        report["requirement_binding"] = binding
    if objective_config is not None:
        report["objective_config"] = objective_config
    (evidence / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    suite = {
        "gp_version": "1.3.1", "known_usage_mask": KNOWN_USAGE_MASK,
        "environment": domain["environment"],
        "scope": {
            "handle_slots": model_adapter.HANDLE_SLOTS, "candidate_count": len(inputs), "max_api_calls_per_case": bound,
            "value_bindings": compile_profile(domain)[2], "candidate_ir": inputs,
            "binding_policy": domain["binding_policy"],
            "candidate_domain": domain,
            "usage_comparison": "GP-defined usage bits, mask 0x7f",
            "expected_outcomes_source": "independent replay of LTL witness inputs through GP Maude model",
        },
        "generation": {key: report[key] for key in (
            "method", "query", "target_formula", "target_predicate", "formula_module", "goal",
            "query_count", "generated_cases", "exhausted_within_declared_domain", "termination")},
        "cases": cases,
    }
    if binding is not None:
        suite["requirement_binding"] = binding
    if objective_config is not None:
        suite["objective_config"] = objective_config
    return suite


def encode_commands(suite: dict) -> str:
    lines = []
    for case in suite["cases"]:
        lines.append(f"CASE {case['id']}")
        for action in case["steps"]:
            op, slot = action["op"], action["slot"]
            if op == "alloc":
                lines.append(f"ALLOC {slot} {action['object_type']} {action['bits']}")
            elif op == "restrict":
                value = f"REF:{action['usage_ref']}" if "usage_ref" in action else str(action["usage"])
                lines.append(f"RESTRICT {slot} {value}")
            elif op == "populate":
                line = f"POPULATE {slot} {model_adapter.aes_key_hex(action['key_hex'])}"
                if action.get("source_action") == "overwrite_release":
                    line += " OVERWRITE_RELEASE"
                lines.append(line)
            elif op == "op_alloc":
                lines.append(f"OP_ALLOC {slot} {action['algorithm']} {action['mode']} {action['bits']}")
            elif op == "op_set_key":
                lines.append(f"OP_SET_KEY {slot} {action['key_slot']}")
            elif op == "op_set_key2":
                lines.append(f"OP_SET_KEY2 {slot} {action['key1_slot']} {action['key2_slot']}")
            elif op == "op_copy":
                lines.append(f"OP_COPY {slot} {action['src_slot']}")
            elif op == "copy_attrs":
                lines.append(f"COPY_ATTRS {slot} {action['src_slot']}")
            elif op == "close_object":
                lines.append(f"CLOSE_OBJECT {slot}")
            elif op == "generate_key":
                lines.append(f"GENERATE_KEY {slot} {action['bits']}")
            elif op == "op_reset":
                lines.append(f"OP_RESET {slot}")
            elif op == "digest_update":
                lines.append(f"DIGEST_UPDATE {slot} {action['data_hex'] or '-'}")
            elif op == "digest_final":
                lines.append(f"DIGEST_FINAL {slot} {action['data_hex'] or '-'} {action['hash_capacity']}")
            elif op == "digest_extract":
                lines.append(f"DIGEST_EXTRACT {slot} {action['hash_capacity']}")
            elif op == "op_info_multiple" and "operation_size" in action:
                lines.append(f"OP_INFO_MULTIPLE {slot} {action['operation_size']}")
            else:
                lines.append(f"{op.upper()} {slot}")
            if "result_slot" in action:
                lines[-1] += f" BIND_RESULT {action['result_slot']}"
    return "\n".join(lines) + ("\n" if lines else "")


def verify_replay(generation_report: Path, replay_path: Path, root: Path = ROOT) -> None:
    generated = json.loads(generation_report.read_text())
    replay = json.loads(replay_path.read_text())
    witnesses = [{"id": item["case"], "steps": item["model_observations"]}
                 for item in generated["iterations"] if item["result"] == "counterexample"]
    predictions = {case["id"]: case for case in replay.get("cases", [])}
    if len(predictions) != len(witnesses) or set(predictions) != {item["id"] for item in witnesses}:
        raise model_adapter.ModelError("generation and replay case IDs differ")
    suite_path = generation_report.parent.parent / "suite.json"
    suite = json.loads(suite_path.read_text())
    inputs = {case["id"]: case for case in suite["cases"]}
    oracle = None
    for witness in witnesses:
        prediction = predictions[witness["id"]]
        traces = prediction.get("allowed_traces", [prediction["steps"]] if "steps" in prediction else [])
        if witness["steps"] in traces:
            continue
        if prediction.get("complete", False):
            raise model_adapter.ModelError(f"case {witness['id']}: LTL witness is outside the complete replay observations")
        if oracle is None:
            oracle = model_adapter.AllowedTraceOracle(
                root, suite, replay, evidence_dir=replay_path.parent / "witness-verification")
        checked = oracle.check_case(witness["id"], inputs[witness["id"]]["steps"], witness["steps"])
        if checked["status"] != "pass":
            raise model_adapter.ModelError(f"case {witness['id']}: witness replay verification {checked['status']}: {checked.get('reason')}")
    print(f"Generation witnesses belong to independent GP replay observations: {len(witnesses)} cases")


def prepare_execution(output_dir: Path, replay_path: Path, root: Path = ROOT) -> None:
    """Prefer proven deterministic cases within the already generated pool.

    Generation order and the original witnesses remain in generation/summary.json.
    A capped observation cache never establishes observational determinism.
    """
    verify_replay(output_dir / "generation/summary.json", replay_path, root)
    suite_path = output_dir / "suite.json"
    suite = json.loads(suite_path.read_text())
    replay = json.loads(replay_path.read_text())
    predictions = {case["id"]: case for case in replay["cases"]}
    ranks = {"deterministic": 0, "nondeterministic": 1, "unknown": 2}
    for case in suite["cases"]:
        prediction = predictions[case["id"]]
        traces = prediction.get("allowed_traces", [])
        classification = ("deterministic" if prediction.get("complete") and len(traces) == 1
                          else "nondeterministic" if len(traces) > 1 else "unknown")
        case["oracle_classification"] = classification
    suite["cases"].sort(key=lambda case: ranks[case["oracle_classification"]])
    suite["execution_order"] = {
        "policy": "deterministic first within the generated pool; stable within each class",
        "scope": "does not establish a globally optimal witness or enlarge the generated pool",
        "classification_counts": dict(Counter(case["oracle_classification"] for case in suite["cases"])),
    }
    replay["cases"] = [predictions[case["id"]] for case in suite["cases"]]
    if "provenance" in replay:
        replay["provenance"]["generation_suite_sha256"] = replay["provenance"].get("suite_sha256")
        replay["provenance"]["suite_sha256"] = model_adapter.suite_fingerprint(suite)
    suite_path.write_text(json.dumps(suite, indent=2) + "\n")
    replay_path.write_text(json.dumps(replay, indent=2) + "\n")
    (output_dir / "commands.txt").write_text(encode_commands(suite))
    print(f"Prepared execution order: {suite['execution_order']['classification_counts']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "formal_model/results/generated")
    parser.add_argument("--candidates", type=Path, default=Path(__file__).resolve().parents[1] / "profiles/toy-domain.json")
    parser.add_argument("--goal", choices=GOALS, default="all")
    parser.add_argument("--requirement-case", help="reviewed source case ID to partially bind")
    parser.add_argument("--usage-bit", type=lambda value: int(value, 0), help="GP usage-bit mask for the state-transition binding")
    parser.add_argument("--requirements", type=Path, help="GP requirement-card catalog (schema 1)")
    parser.add_argument("--actor-api", choices=("TEE_RestrictObjectUsage1", "TEE_ResetTransientObject", "TEE_FreeTransientObject"), help="actor API for a derived two-object objective")
    parser.add_argument("--actor-binding", help="actor object binding name from the Profile")
    parser.add_argument("--watch-binding", help="watched object binding name from the Profile")
    parser.add_argument("--max-cases", type=int, help="override Profile max_cases; 0 exhausts the bounded domain")
    parser.add_argument("--timeout", type=int, default=180, help="seconds per modelCheck query")
    parser.add_argument("--verify-replay", type=Path, help="compare saved generation witnesses to expected.json")
    parser.add_argument("--prepare-execution", type=Path, help="verify allowed replay traces and prioritize deterministic generated cases")
    args = parser.parse_args()
    try:
        if args.timeout < 1:
            parser.error("--timeout must be positive")
        if args.prepare_execution:
            prepare_execution(args.output_dir, args.prepare_execution, args.root.resolve())
            return 0
        if args.verify_replay:
            verify_replay(args.output_dir / "generation/summary.json", args.verify_replay, args.root.resolve())
            return 0
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for name in ("suite.json", "commands.txt", "generation/summary.json"):
            (args.output_dir / name).unlink(missing_ok=True)
        domain = load_domain(args.candidates)
        suite = generate_suite(args.root.resolve(), args.output_dir, domain,
                               args.goal, args.max_cases, args.timeout, args.candidates,
                               args.requirement_case, args.usage_bit, args.requirements,
                               args.actor_api, args.actor_binding, args.watch_binding)
        (args.output_dir / "suite.json").write_text(json.dumps(suite, indent=2) + "\n")
        (args.output_dir / "commands.txt").write_text(encode_commands(suite))
        counts = Counter(case["kind"] for case in suite["cases"])
        calls = sum(len(case["steps"]) for case in suite["cases"])
        print(f"LTL-generated {len(suite['cases'])} cases, {calls} API calls; kinds={dict(counts)}; "
              f"goal={args.goal}; exhausted={suite['generation']['exhausted_within_declared_domain']}")
        print(f"Suite: {(args.output_dir / 'suite.json').resolve()}")
        print(f"Evidence: {(args.output_dir / 'generation/summary.json').resolve()}")
        return 0
    except (model_adapter.ModelError, OSError, ValueError) as error:
        print(f"generate: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
