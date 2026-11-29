#!/usr/bin/env python3
"""Build a traceable, conservative GP PDF heading review ledger.

All rows are proposals until a reviewer verifies the clause against the PDF.
The script never forces historical part counts and never changes the catalog.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re

SECTION_RE = re.compile(
    r"^\s*((?:\d+(?:\.\d+)+)|(?:[A-Z]\.\d+(?:\.\d+)*))\s+([^\n]+)$"
)
SECTION_TOKEN_RE = re.compile(
    r"(?<![\w.])((?:\d+(?:\.\d+)+)|(?:[A-Z]\.\d+(?:\.\d+)*))(?![\w.])"
)
API_HEADINGS = (
    "Description", "Parameters", "Return Code", "Return Value",
    "Panic Reasons", "Backward Compatibility", "Result Size",
    "Result Sizes", "General Principles", "Application", "Generation",
)
PAGE_RE = re.compile(r"(?<!\d)(\d{1,3})\s*/\s*375")
WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*|0x[0-9a-fA-F]+")
STOP = {
    "the", "and", "for", "from", "with", "that", "this", "then",
    "when", "where", "which", "shall", "should", "will", "may",
    "object", "function", "value", "result", "call", "valid",
    "parameter", "parameters", "tee", "api", "case", "cases",
}


def words(text: str) -> set[str]:
    result: set[str] = set()
    for token in WORD_RE.findall(text):
        t = token.lower()
        result.update(p for p in t.split("_") if len(p) > 2 and p not in STOP)
    return result


def pdf_pages(pdf_text: Path) -> list[tuple[int, str]]:
    result = []
    for chunk in pdf_text.read_text().split("\f"):
        match = PAGE_RE.search(chunk[:500])
        if match:
            result.append((int(match.group(1)), chunk))
    return result


def section_index(pdf_text: Path) -> dict[str, list[dict]]:
    result: dict[str, list[dict]] = {}
    for page, chunk in pdf_pages(pdf_text):
        for line_no, line in enumerate(chunk.splitlines(), 1):
            match = SECTION_RE.match(line)
            if not match:
                continue
            section, heading = match.groups()
            heading = heading.strip()
            if "...." in heading or len(heading) > 130:
                continue
            result.setdefault(section, []).append({
                "section": section,
                "page": page,
                "heading": heading,
                "pdf_text_line": line_no,
            })
    return result


def api_parts(path: Path) -> dict[str, dict]:
    page = None
    current = None
    parts: dict[str, dict] = {}
    for line_no, line in enumerate(path.read_text().splitlines(), 1):
        match = re.match(r"\[PDF page (\d+)\]", line)
        if match:
            page = int(match.group(1))
            continue
        h = line.strip()
        if h in API_HEADINGS:
            current = h
            parts.setdefault(h, {
                "heading": h, "heading_line": line_no,
                "page": page, "lines": [],
            })
            continue
        clean = line.strip()
        if (current and clean and not clean.startswith((
                "Copyright", "The technology provided",
                "The technology", "information is governed",
                "prohibited.", "Specification Number:",
                "TEE Internal Core API Specification"))
                and not re.search(r"\b\d+\s*/\s*375\b", clean)):
            parts[current]["lines"].append((line_no, page, clean))
    return parts


def bullet_paragraphs(lines: list[tuple[int, int | None, str]]) -> list[tuple[int, int | None, str]]:
    result: list[tuple[int, int | None, str]] = []
    current: tuple[int, int | None, str] | None = None
    for no, page, line in lines:
        if line.startswith(("•", "o ")):
            if current is not None:
                result.append(current)
            current = (no, page, line)
        elif current is not None:
            current = (current[0], current[1], current[2] + " " + line)
    if current is not None:
        result.append(current)
    return result


def scored_api_parts(case: dict, case_id: str, parts: dict[str, dict]) -> list[dict]:
    expected = case["expect"]
    result_code = str(expected.get("result", ""))
    specific_stop = STOP | {"error", "errors", "code", "return", "returned", "result", "status", "valid", "invalid"}
    condition_tokens = words(case["input_condition"]) - specific_stop
    query = words(
        case_id.split("-", 2)[-1].replace("_", " ") + " "
        + case["input_condition"] + " "
        + (result_code if result_code.startswith("TEE_ERROR_") else "") + " "
        + " ".join(expected.get("relations", []))
    )
    ranked = []
    for name, part in parts.items():
        lines = part["lines"]
        if not lines:
            continue
        candidates = (bullet_paragraphs(lines) if name in
                      ("Panic Reasons", "Return Code", "Return Value") else lines)
        if not candidates:
            candidates = lines
        line_scores = []
        for no, page, line in candidates:
            overlap = len(query & words(line))
            if result_code.startswith("TEE_ERROR_") and result_code in line:
                overlap += 3
            line_scores.append((overlap, no, page, line))
        best = max(line_scores)
        ranked.append({
            "heading": name,
            "heading_page": part["page"],
            "heading_line": part["heading_line"],
            "evidence_page": best[2],
            "evidence_line": best[1],
            "evidence_excerpt": best[3][:500],
            "token_overlap": best[0],
            "condition_overlap": len(condition_tokens & (words(best[3]) - specific_stop)),
        })
    return sorted(ranked, key=lambda x: x["token_overlap"], reverse=True)

def section_citations(source: dict) -> list[str]:
    return list(dict.fromkeys(SECTION_TOKEN_RE.findall(source["section"])))


def audit_case(card: dict, case: dict, by_section: dict,
               api_dir: Path, api_sections: dict[str, str]) -> dict:
    citations = section_citations(card["source"])
    evidence = []
    unresolved = []
    for section in citations:
        matches = by_section.get(section, [])
        pages = set(card["source"]["pages"])
        on_page = [m for m in matches if m["page"] in pages]
        if on_page:
            evidence.append(on_page[0])
        elif matches:
            # The clause may continue on a later page; retain the heading page
            # and flag the mismatch for source review.
            evidence.append(matches[0])
            unresolved.append(f"section {section} heading outside cited pages")
        else:
            unresolved.append(f"section {section} heading not found in PDF text")
    api_file = api_dir / (card["function"] + ".txt")
    parts = api_parts(api_file) if api_file.exists() else {}
    ranked = scored_api_parts(case, card["id"], parts)
    source_api_section = api_sections[card["function"]]
    direct_api_section = source_api_section in citations
    top = ranked[0] if ranked else None
    next_best = ranked[1] if len(ranked) > 1 else None
    margin = (top["token_overlap"] - next_best["token_overlap"]
              if top and next_best else 0)
    if len(citations) > 1:
        confidence = "ambiguous_multiple_sections"
        reason = "Source cites multiple PDF sections; a primary part requires clause-level review."
    elif unresolved:
        confidence = "section_page_review_needed"
        reason = "Section heading is outside listed source pages or missing."
    elif direct_api_section and top and top["token_overlap"] >= 3 and margin >= 2:
        confidence = "api_subheading_candidate"
        reason = "API subheading has lexical evidence; human clause review still required."
    elif not direct_api_section and evidence:
        confidence = "global_section_candidate"
        reason = "Cited global section heading found; clause-level review still required."
    else:
        confidence = "low_confidence"
        reason = "PDF heading evidence alone does not locate the requirement clause."
    guarded = None
    guarded_reason = None
    if direct_api_section and len(citations) == 1 and not unresolved:
        available = {hit["heading"]: hit for hit in ranked}
        outcome = case["expect"].get("outcome")
        result_code = str(case["expect"].get("result", ""))
        panic = available.get("Panic Reasons")
        ret = available.get("Return Code")
        desc = available.get("Description")
        suffix = card["id"].rsplit("-", 1)[-1].lower()
        if outcome == "panic" and panic and panic["token_overlap"] >= 3:
            excerpt = panic["evidence_excerpt"].lower()
            generic = ("implementation detects any" in excerpt
                       or "any other error" in excerpt)
            if not generic or any(term in suffix for term in
                                  ("detected", "other_error", "unrepresentable")):
                guarded = "Panic Reasons"
                guarded_reason = (
                    "Panic outcome and specific matching Panic Reasons clause "
                    "on the cited API page; source review still required."
                )
        elif (result_code.startswith("TEE_ERROR_") and ret
              and result_code in ret["evidence_excerpt"]
              and ret["token_overlap"] >= 4
              and ret["condition_overlap"] >= 2):
            guarded = "Return Code"
            guarded_reason = (
                "The case's exact error symbol and input terms match a "
                "Return Code bullet on the cited API page; review still required."
            )
        elif (desc and top and top["heading"] == "Description"
              and desc["token_overlap"] >= 4 and margin >= 2
              and outcome != "panic"):
            guarded = "Description"
            guarded_reason = (
                "Defining input or state relation has distinct lexical evidence "
                "under Description; clause review still required."
            )
    result = {
        "id": card["id"],
        "function": card["function"],
        "source_section": card["source"]["section"],
        "source_pages": card["source"]["pages"],
        "section_heading_evidence": evidence,
        "section_evidence_issues": unresolved,
        "direct_api_section_cited": direct_api_section,
        "api_subheading_candidates": ranked if direct_api_section else [],
        "confidence": confidence,
        "reason": reason,
        "guarded_candidate": guarded,
        "guarded_reason": guarded_reason,
        "review_status": "unreviewed",
        "verified_part": card["source"].get("part"),
    }
    if result["verified_part"] is not None:
        # Existing 11 parts were individually compared to API extracts.
        matching = [r for r in ranked
                    if r["heading"] == result["verified_part"]]
        global_match = [r for r in evidence
                        if r["heading"] == result["verified_part"]]
        if matching or global_match:
            result["review_status"] = "direct_part_previously_reviewed"
            result["confidence"] = "reviewed_direct"
            result["reason"] = "Direct API subheading and case semantics checked against PDF extract."
        else:
            result["section_evidence_issues"].append(
                "verified_part lacks matching API extract heading"
            )
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--mapping", type=Path, required=True)
    parser.add_argument("--pdf-text", type=Path, required=True)
    parser.add_argument("--api-sections", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    catalog = json.loads(args.catalog.read_text())
    mapping = json.loads(args.mapping.read_text())
    legacy = {r["source_id"]: r["legacy_semantic_record"]
              for r in mapping["records"]}
    by_section = section_index(args.pdf_text)
    api_sections = {f["function"]: f["source"]["section"]
                    for f in catalog["functions"]}
    rows = [audit_case(card, legacy[card["id"]], by_section,
                       args.api_sections, api_sections)
            for card in catalog["cards"]]
    issues = Counter(issue for row in rows
                     for issue in row["section_evidence_issues"])
    reviewed = Counter(row["verified_part"] for row in rows
                       if row["review_status"] == "direct_part_previously_reviewed")
    result = {
        "pdf_sha256": catalog["source"]["pdf_sha256"],
        "method": (
            "Pass 1 source section/page heading lookup, Pass 2 API subheading "
            "evidence ranking, Pass 3 separate human review required. "
            "No automated suggestion is treated as a verified source.part."
        ),
        "summary": {
            "cards": len(rows),
            "section_heading_evidence_found": sum(
                bool(r["section_heading_evidence"]) for r in rows
            ),
            "cases_with_section_evidence_issues": sum(
                bool(r["section_evidence_issues"]) for r in rows
            ),
            "previously_verified_direct_parts": dict(reviewed),
            "unreviewed_parts": sum(r["verified_part"] is None for r in rows),
            "guarded_candidate_counts": dict(Counter(
                r["guarded_candidate"] for r in rows
                if r["guarded_candidate"] and not r["verified_part"]
            )),
            "issue_types": dict(issues),
        },
        "rows": rows,
    }
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(result["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()
