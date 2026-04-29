#!/usr/bin/env python3
"""
Per-vulnerability-category breakdown analysis for exploit-level paired outcomes.

Inputs:
- result/exploit_level_paired_analysis/paired_exploit_details.csv
- data/bug_list_135.xlsx

Outputs:
- category_breakdown_summary.csv
- category_breakdown_detailed.csv

Main goal:
- identify which vulnerability categories benefit most from AEC
- identify which categories remain difficult
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict, List

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent


def detect_buglist_columns(df: pd.DataFrame) -> Dict[str, str]:
    exploit_candidates = ["exploit_id", "name", "bug", "poc_id"]
    category_candidates = ["vuln_category", "漏洞类型", "category", "type"]

    exploit_col = None
    category_col = None

    for col in exploit_candidates:
        if col in df.columns:
            exploit_col = col
            break
    for col in category_candidates:
        if col in df.columns:
            category_col = col
            break

    if exploit_col is None or category_col is None:
        raise ValueError(
            f"Cannot detect exploit/category columns from buglist. Columns are: {list(df.columns)}"
        )

    return {"exploit": exploit_col, "category": category_col}


def classify_main_transition(row: pd.Series) -> str:
    total = int(row["#Exploits"])
    if total == 0:
        return "limited change"

    non_success_after = total - int(row["AEC success count"])
    l4_to_l5 = int(row["L4→L5"])
    l3_to_l5 = int(row["L3→L5"])
    up = int(row["L3/L4→L5"])
    down = int(row["L5→L3/L4"])
    delta = float(row["ΔESR"])
    aec_lr = float(row["AEC LR"])

    if up == 0 and down == 0:
        return "limited change"
    if delta > 0.05 and l4_to_l5 >= max(l3_to_l5, 1):
        return "mostly L4→L5"
    if aec_lr < 0.5 or non_success_after / total > 0.6:
        return "still dominated by L3/L4"
    if abs(delta) < 0.02 and up <= 1 and down <= 1:
        return "limited change"
    return "mixed"


def build_summary(merged: pd.DataFrame, small_sample_threshold: int = 5) -> pd.DataFrame:
    rows: List[Dict[str, object]] = []

    for category, group in merged.groupby("vuln_category", sort=False):
        n = len(group)
        base_esr = float(group["base_success"].mean())
        aec_esr = float(group["aec_success"].mean())
        base_lr = float(group["base_loadable"].mean())
        aec_lr = float(group["aec_loadable"].mean())

        l3_to_l5 = int(((group["final_level_base"] == 3) & (group["final_level_aec"] == 5)).sum())
        l4_to_l5 = int(((group["final_level_base"] == 4) & (group["final_level_aec"] == 5)).sum())
        l5_to_l4 = int(((group["final_level_base"] == 5) & (group["final_level_aec"] == 4)).sum())
        l5_to_l3 = int(((group["final_level_base"] == 5) & (group["final_level_aec"] == 3)).sum())

        up = l3_to_l5 + l4_to_l5
        down = l5_to_l4 + l5_to_l3

        row = {
            "Category": category,
            "#Exploits": int(n),
            "Base ESR": base_esr,
            "AEC ESR": aec_esr,
            "ΔESR": aec_esr - base_esr,
            "Base LR": base_lr,
            "AEC LR": aec_lr,
            "ΔLR": aec_lr - base_lr,
            "L3/L4→L5": up,
            "L5→L3/L4": down,
            "Net": up - down,
            "L3→L5": l3_to_l5,
            "L4→L5": l4_to_l5,
            "L5→L4": l5_to_l4,
            "L5→L3": l5_to_l3,
            "Base success count": int(group["base_success"].sum()),
            "AEC success count": int(group["aec_success"].sum()),
            "small_sample_warning": "yes" if n < small_sample_threshold else "",
        }
        row["Main transition"] = classify_main_transition(pd.Series(row))
        rows.append(row)

    summary_df = pd.DataFrame(rows)
    if summary_df.empty:
        return summary_df

    summary_df = summary_df.sort_values(
        by=["ΔESR", "Net", "#Exploits"],
        ascending=[False, False, False],
    ).reset_index(drop=True)
    return summary_df


def print_brief_summary(summary_df: pd.DataFrame) -> None:
    if summary_df.empty:
        print("No category-level records found.")
        return

    print("\nPer-vulnerability-category breakdown summary")
    print("=" * 100)

    top_improved = summary_df.head(5)[["Category", "#Exploits", "ΔESR", "Net", "Main transition"]]
    print("Top improved categories:")
    print(top_improved.to_string(index=False))
    print()

    little_change = summary_df[summary_df["ΔESR"].abs() < 0.02][
        ["Category", "#Exploits", "ΔESR", "Net", "Main transition"]
    ].head(10)
    print("Categories with little or no improvement:")
    if little_change.empty:
        print("  None")
    else:
        print(little_change.to_string(index=False))
    print()

    l4_driven = summary_df[summary_df["L4→L5"] >= summary_df["L3→L5"]][
        ["Category", "#Exploits", "L3→L5", "L4→L5", "Net", "Main transition"]
    ].sort_values(["L4→L5", "Net"], ascending=[False, False]).head(10)
    print("Categories whose positive migration is mainly driven by L4→L5:")
    if l4_driven.empty:
        print("  None")
    else:
        print(l4_driven.to_string(index=False))
    print("=" * 100)


def main() -> None:
    parser = argparse.ArgumentParser(description="Category-level breakdown for paired exploit outcomes")
    parser.add_argument(
        "--paired-details",
        type=Path,
        default=REPO_ROOT / "result" / "exploit_level_paired_analysis" / "paired_exploit_details.csv",
        help="Path to paired_exploit_details.csv",
    )
    parser.add_argument(
        "--buglist",
        type=Path,
        default=REPO_ROOT / "data" / "bug_list_135.xlsx",
        help="Path to bug list Excel with vulnerability category mapping",
    )
    parser.add_argument(
        "--outdir",
        type=Path,
        default=REPO_ROOT / "result" / "exploit_level_paired_analysis",
        help="Output directory",
    )
    parser.add_argument(
        "--small-sample-threshold",
        type=int,
        default=5,
        help="Threshold below which a category is flagged as a small sample",
    )
    args = parser.parse_args()

    paired_df = pd.read_csv(args.paired_details)
    bug_df = pd.read_excel(args.buglist)

    mapping = detect_buglist_columns(bug_df)
    category_map = (
        bug_df[[mapping["exploit"], mapping["category"]]]
        .dropna()
        .drop_duplicates()
        .rename(columns={mapping["exploit"]: "exploit", mapping["category"]: "vuln_category"})
    )

    merged = paired_df.merge(category_map, on="exploit", how="left")
    merged["vuln_category"] = merged["vuln_category"].fillna("Unknown")

    summary_df = build_summary(merged, small_sample_threshold=args.small_sample_threshold)
    detailed_df = merged.sort_values(["vuln_category", "model", "exploit"]).reset_index(drop=True)

    args.outdir.mkdir(parents=True, exist_ok=True)
    summary_path = args.outdir / "category_breakdown_summary.csv"
    detailed_path = args.outdir / "category_breakdown_detailed.csv"

    summary_df.to_csv(summary_path, index=False, encoding="utf-8")
    detailed_df.to_csv(detailed_path, index=False, encoding="utf-8")

    print(f"Saved summary to: {summary_path}")
    print(f"Saved detailed breakdown to: {detailed_path}")
    print_brief_summary(summary_df)


if __name__ == "__main__":
    main()
