#!/usr/bin/env python3
"""
Evaluation Script for SAST Benchmark Experiment on PyGoat (15 Scenarios)
Thesis: Analisis Komparatif Efektivitas Alat SAST Tunggal dan Kombinasi Multi-Tools
        terhadap Akurasi Penilaian Keamanan Perangkat Lunak Python

Focus:
- Evaluasi Kinerja Confusion Matrix (TP, TN, FP, FN, Accuracy, Precision, Recall, F1-Score)
- 15 Skenario Kombinasi (Skenario A, B, C, D) untuk Bandit, Semgrep, Bearer, dan CodeQL
"""

import csv
import json
import os
import re
import sys
from itertools import combinations
from typing import Dict, List, Set, Tuple

# Enable UTF-8 output on Windows terminal
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GROUND_TRUTH_FILE = os.path.join(PROJECT_ROOT, "ground_truth.json")
RESULTS_DIR = os.path.join(PROJECT_ROOT, "sast-results")
OUTPUT_CSV = os.path.join(PROJECT_ROOT, "sast_evaluation_summary.csv")

ALL_TOOLS = [
    "bandit",
    "semgrep",
    "bearer",
    "codeql"
]

TOOL_DISPLAY_NAMES = {
    "bandit": "Bandit",
    "semgrep": "Semgrep",
    "bearer": "Bearer-Tool",
    "codeql": "CodeQL"
}


def load_ground_truth(filepath: str) -> List[Dict]:
    """Load ground truth vulnerabilities list."""
    if not os.path.exists(filepath):
        print(f"[!] Error: Ground truth file '{filepath}' not found!")
        sys.exit(1)
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def normalize_path(path: str) -> str:
    """Normalize file path to use forward slashes and relative to project root."""
    path = path.replace("\\", "/")
    path = re.sub(r"^.*?pygoat-master/", "", path)
    path = re.sub(r"^(\./)+", "", path)
    return path.strip("/")


def filter_python_findings(findings: List[Dict]) -> List[Dict]:
    """Keep only Python source code findings outside the sast-results directory."""
    filtered = []
    for item in findings:
        norm_file = normalize_path(item.get("file", ""))
        if not norm_file or norm_file.startswith("sast-results/"):
            continue
        if not norm_file.endswith(".py"):
            continue
        item_copy = dict(item)
        item_copy["file"] = norm_file
        filtered.append(item_copy)
    return filtered


def deduplicate_findings(findings: List[Dict]) -> List[Dict]:
    """Deduplicate findings by normalized (file, line) location for union evaluation."""
    seen_locations: Set[Tuple[str, int]] = set()
    unique_findings: List[Dict] = []

    for item in findings:
        norm_file = normalize_path(item.get("file", ""))
        try:
            line_num = int(item.get("line") or 0)
        except (ValueError, TypeError):
            line_num = 0

        loc_key = (norm_file, line_num)
        if loc_key not in seen_locations:
            seen_locations.add(loc_key)
            item_copy = dict(item)
            item_copy["file"] = norm_file
            item_copy["line"] = line_num
            unique_findings.append(item_copy)

    return unique_findings


class SASTParser:
    """Parsers for each of the 4 SAST tools outputs."""

    @staticmethod
    def _safe_load_json(filepath: str):
        if not os.path.exists(filepath) or os.path.getsize(filepath) == 0:
            return None
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                return json.load(f)
        except Exception as e:
            print(f"    [!] Warning: Could not parse JSON from {filepath}: {e}")
            return None

    @staticmethod
    def parse_bandit(filepath: str) -> List[Dict]:
        """Parse Bandit JSON report."""
        findings = []
        data = SASTParser._safe_load_json(filepath)
        if not data:
            return findings
        for item in data.get("results", []):
            findings.append({
                "tool": "bandit",
                "file": normalize_path(item.get("filename", "")),
                "line": int(item.get("line_number") or 0),
                "rule_id": item.get("test_id", ""),
                "message": item.get("issue_text", "")
            })
        return findings

    @staticmethod
    def parse_semgrep(filepath: str) -> List[Dict]:
        """Parse Semgrep JSON report."""
        findings = []
        data = SASTParser._safe_load_json(filepath)
        if not data:
            return findings
        for item in data.get("results", []):
            start = item.get("start") or {}
            findings.append({
                "tool": "semgrep",
                "file": normalize_path(item.get("path", "")),
                "line": int(start.get("line") or 0),
                "rule_id": item.get("check_id", ""),
                "message": item.get("extra", {}).get("message", "")
            })
        return findings

    @staticmethod
    def parse_sarif(filepath: str, tool_name: str) -> List[Dict]:
        """Generic SARIF parser for CodeQL and other SARIF tools."""
        findings = []
        data = SASTParser._safe_load_json(filepath)
        if not data:
            return findings
        for run in data.get("runs", []):
            for res in run.get("results", []):
                rule_id = res.get("ruleId", "")
                message = (res.get("message") or {}).get("text", "")
                for loc in res.get("locations", []):
                    ploc = loc.get("physicalLocation") or {}
                    uri = (ploc.get("artifactLocation") or {}).get("uri", "")
                    region = ploc.get("region") or {}
                    start_line = region.get("startLine") or 0
                    findings.append({
                        "tool": tool_name,
                        "file": normalize_path(uri),
                        "line": int(start_line),
                        "rule_id": rule_id,
                        "message": message
                    })
        return findings

    @staticmethod
    def parse_bearer(filepath: str) -> List[Dict]:
        """Parse Bearer CLI JSON report (grouped by severity levels)."""
        findings = []
        data = SASTParser._safe_load_json(filepath)
        if not data or not isinstance(data, dict):
            return findings

        severity_buckets = ("critical", "high", "medium", "low", "warning")
        raw_items = []
        for sev in severity_buckets:
            bucket = data.get(sev)
            if isinstance(bucket, list):
                raw_items.extend(bucket)

        # Fallback if findings are stored under top-level 'findings' or 'results'
        if not raw_items:
            for alt_key in ("findings", "results"):
                if isinstance(data.get(alt_key), list):
                    raw_items.extend(data[alt_key])

        for item in raw_items:
            if not isinstance(item, dict):
                continue
            sink = item.get("sink") or {}
            raw_line = item.get("line_number") or sink.get("start") or 0
            try:
                line_num = int(raw_line)
            except (ValueError, TypeError):
                line_num = 0

            raw_file = item.get("filename") or item.get("full_filename") or ""
            findings.append({
                "tool": "bearer",
                "file": normalize_path(raw_file),
                "line": line_num,
                "rule_id": item.get("id") or item.get("rule_id") or "",
                "message": item.get("title") or item.get("description") or ""
            })
        return findings


def load_tool_findings(tool: str) -> List[Dict]:
    """Dispatch to specific parser according to available report file."""
    base = os.path.join(RESULTS_DIR, tool)
    raw_findings: List[Dict] = []

    if tool == "bandit":
        if os.path.exists(f"{base}.json"):
            raw_findings = SASTParser.parse_bandit(f"{base}.json")
        elif os.path.exists(os.path.join(PROJECT_ROOT, "bandit-results.json")):
            raw_findings = SASTParser.parse_bandit(os.path.join(PROJECT_ROOT, "bandit-results.json"))
    elif tool == "semgrep":
        if os.path.exists(f"{base}.json"):
            raw_findings = SASTParser.parse_semgrep(f"{base}.json")
        elif os.path.exists(os.path.join(PROJECT_ROOT, "semgrep-results.json")):
            raw_findings = SASTParser.parse_sarif(os.path.join(PROJECT_ROOT, "semgrep-results.json"), "semgrep")
    elif tool == "bearer":
        if os.path.exists(f"{base}.json"):
            raw_findings = SASTParser.parse_bearer(f"{base}.json")
        elif os.path.exists(f"{base}.sarif"):
            raw_findings = SASTParser.parse_sarif(f"{base}.sarif", "bearer")
        elif os.path.exists(os.path.join(PROJECT_ROOT, "bearer-results.json")):
            raw_findings = SASTParser.parse_bearer(os.path.join(PROJECT_ROOT, "bearer-results.json"))
    elif tool == "codeql":
        if os.path.exists(f"{base}.sarif"):
            raw_findings = SASTParser.parse_sarif(f"{base}.sarif", "codeql")
        elif os.path.exists(os.path.join(PROJECT_ROOT, "codeql-results.sarif")):
            raw_findings = SASTParser.parse_sarif(os.path.join(PROJECT_ROOT, "codeql-results.sarif"), "codeql")

    return filter_python_findings(raw_findings)


def is_matching(finding: Dict, gt: Dict, line_tolerance: int = 5) -> bool:
    """Check if a SAST finding matches a Ground Truth entry."""
    f_file = normalize_path(finding.get("file", ""))
    gt_file = normalize_path(gt.get("file", ""))

    if not f_file or not gt_file:
        return False

    if f_file != gt_file and not f_file.endswith("/" + gt_file):
        return False

    try:
        f_line = int(finding.get("line") or 0)
    except (ValueError, TypeError):
        f_line = 0

    gt_line = int(gt.get("line") or 0)
    if f_line <= 0:
        return gt_line <= 0

    min_line = max(1, gt_line - line_tolerance)
    max_line = gt_line + line_tolerance

    return min_line <= f_line <= max_line


def evaluate_findings(
    findings: List[Dict],
    ground_truth: List[Dict],
    total_global_fp: int = 0
) -> Tuple[int, int, int, int, float, float, float, float]:
    """Compute TP, TN, FP, FN, Accuracy, Precision, Recall, and F1-Score."""
    detected_gt_ids: Set[str] = set()
    tp_findings_indices: Set[int] = set()

    for i, finding in enumerate(findings):
        for gt in ground_truth:
            if is_matching(finding, gt):
                detected_gt_ids.add(gt["id"])
                tp_findings_indices.add(i)

    tp = len(detected_gt_ids)
    fn = len(ground_truth) - tp
    fp = len(findings) - len(tp_findings_indices)
    tn = max(0, total_global_fp - fp)

    total_cases = tp + tn + fp + fn
    accuracy = (tp + tn) / total_cases if total_cases > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    return tp, tn, fp, fn, accuracy, precision, recall, f1


def main():
    print("=" * 80)
    print("SAST BENCHMARK EVALUATOR (PyGoat) - 15 SCENARIOS COMBINATORIAL ANALYSIS")
    print("Thesis Research Evaluation Pipeline (Bandit, Semgrep, Bearer, CodeQL)")
    print("=" * 80)

    gt_data = load_ground_truth(GROUND_TRUTH_FILE)
    print(f"[*] Loaded Ground Truth: {len(gt_data)} vulnerabilities")

    os.makedirs(RESULTS_DIR, exist_ok=True)

    # 1. Collect deduplicated Python findings for individual tools
    tools_findings: Dict[str, List[Dict]] = {}
    print("\n[*] Loading scan outputs from:", RESULTS_DIR)
    for tool in ALL_TOOLS:
        raw_list = load_tool_findings(tool)
        dedup_list = deduplicate_findings(raw_list)
        tools_findings[tool] = dedup_list
        if dedup_list:
            status = f"{len(dedup_list)} unique .py findings (raw: {len(raw_list)})"
        else:
            status = "Not found / 0 findings"
        print(f"    - {TOOL_DISPLAY_NAMES[tool].ljust(12)}: {status}")

    # Compute global deduplicated false-positive pool across all 4 tools for TN calculation
    all_tools_findings = deduplicate_findings(
        [f for t in ALL_TOOLS for f in tools_findings[t]]
    )
    total_global_fp = sum(
        1 for f in all_tools_findings
        if not any(is_matching(f, gt) for gt in gt_data)
    )

    # 2. Compute 15 Scenarios
    records = []
    scenario_counter = 1
    scenario_letters = {1: "Skenario A", 2: "Skenario B", 3: "Skenario C", 4: "Skenario D"}

    for k in range(1, len(ALL_TOOLS) + 1):
        letter = scenario_letters[k]
        for combo in combinations(ALL_TOOLS, k):
            tool_display = " + ".join(TOOL_DISPLAY_NAMES[t] for t in combo)
            if k == len(ALL_TOOLS):
                scenario_name = f"{letter} - {tool_display} (Semua Tools)"
            else:
                scenario_name = f"{letter} - {tool_display}"

            # Combine findings using deduplicated Union strategy
            merged = []
            for t in combo:
                merged.extend(tools_findings[t])
            combined_findings = deduplicate_findings(merged)

            tp, tn, fp, fn, acc, prec, rec, f1 = evaluate_findings(
                combined_findings, gt_data, total_global_fp=total_global_fp
            )
            records.append({
                "scenario_id": f"SCN-{scenario_counter:03d}",
                "scenario_name": scenario_name,
                "k_tools": k,
                "tool_combination": "+".join(combo),
                "total_findings": len(combined_findings),
                "TP": tp,
                "TN": tn,
                "FP": fp,
                "FN": fn,
                "Accuracy (%)": f"{acc * 100:.2f}%",
                "Precision (%)": f"{prec * 100:.2f}%",
                "Recall (%)": f"{rec * 100:.2f}%",
                "F1_Score (%)": f"{f1 * 100:.2f}%"
            })
            scenario_counter += 1

    # Export Scenarios Summary CSV
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as csvfile:
        fieldnames = [
            "scenario_id",
            "scenario_name",
            "k_tools",
            "total_findings",
            "TP",
            "TN",
            "FP",
            "FN",
            "Accuracy (%)",
            "Precision (%)",
            "Recall (%)",
            "F1_Score (%)"
        ]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)

    print(f"\n[+] Successfully evaluated {len(records)} scenarios!")
    print(f"[+] Full results exported to: {OUTPUT_CSV}")

    # 3. Generate Clean Markdown Summary (ONLY 15 SCENARIOS TABLE)
    summary_md = "## 📊 Ringkasan Evaluasi Kinerja SAST (4 Tools - PyGoat)\n\n"
    summary_md += f"**Total Ground Truth Vulnerabilities:** {len(gt_data)} celah\n\n"
    summary_md += "| Skenario Pengujian | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1-Score (%) |\n"
    summary_md += "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n"

    for r in records:
        summary_md += f"| {r['scenario_name']} | {r['TP']} | {r['TN']} | {r['FP']} | {r['FN']} | {r['Accuracy (%)']} | {r['Precision (%)']} | {r['Recall (%)']} | {r['F1_Score (%)']} |\n"

    print("\n" + summary_md)

    # Output to GitHub Step Summary
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary_md)


if __name__ == "__main__":
    main()
