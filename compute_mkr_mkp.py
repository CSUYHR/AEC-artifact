#!/usr/bin/env python3
"""
Compute MKR (Must-Keep Rate) and MKP (Must-Keep Preservation Score) for a given
translation JSONL and AEC JSON. MKR is 1 if all must_keep_literals appear in the
generated code; otherwise 0. MKP is the fraction of must_keep_literals that appear.

Default paths (modify as needed):
  AEC:     data/dataset_135/aec_results_deepseek_135.json
  JSONL:   api_inference_results/api_batch_infer_aec_135/<run>.jsonl
  Buglist: data/bug_list_135.xlsx
  Outdir:  MKR_result

Usage (overriding defaults):
  python compute_mkr_mkp.py --aec ... --jsonl ... --buglist ... --outdir ...
"""
import argparse
import json
from pathlib import Path
from statistics import mean, median
import pandas as pd


def load_aec(path: Path):
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def load_translations(path: Path):
    trans = {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            trans[o["name"]] = o["content"]
    return trans


def load_buglist(path: Path, trans_keys):
    if path and path.exists():
        try:
            df = pd.read_excel(path)
            if "bug" in df.columns:
                return df["bug"].tolist()
        except Exception:
            pass
    return list(trans_keys)


def compute(aec_data, trans_data, bug_names):
    details = {}
    mkr_list, mkp_list, lengths = [], [], []
    for bug in bug_names:
        code = trans_data.get(bug, "")
        if not code:
            continue
        aec = aec_data.get(bug, {}).get("aec_analysis", {})
        must_keep = (aec.get("constraints") or {}).get("must_keep_literals") or []
        total = len(must_keep)
        lengths.append(total)
        if total == 0:
            mkr = 1.0
            mkp = 1.0
            missing = []
        else:
            missing = [lit for lit in must_keep if lit not in code]
            hit = total - len(missing)
            mkr = 1.0 if len(missing) == 0 else 0.0
            mkp = hit / total
        mkr_list.append(mkr)
        mkp_list.append(mkp)
        details[bug] = {
            "total_must_keep": total,
            "hits": total - len(missing),
            "missing": missing,
            "MKR": mkr,
            "MKP": mkp,
        }
    summary = {
        "samples": len(mkr_list),
        "MKR_avg": mean(mkr_list) if mkr_list else 0.0,
        "MKP_avg": mean(mkp_list) if mkp_list else 0.0,
        "must_keep_len_avg": mean(lengths) if lengths else 0.0,
        "must_keep_len_median": median(lengths) if lengths else 0.0,
    }
    return summary, details


def main():
    repo_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser()
    parser.add_argument("--aec", type=Path, default=repo_root / "data" / "dataset_135" / "aec_results_deepseek_135.json",
                        help="Path to AEC JSON")
    parser.add_argument("--jsonl", type=Path, default=repo_root / "api_inference_results" / "api_batch_infer_aec_135" / "20260105_18h_deepseek-v3_aec.jsonl",
                        help="Path to translation JSONL")
    parser.add_argument("--buglist", type=Path, default=repo_root / "data" / "bug_list_135.xlsx",
                        help="Optional bug list Excel")
    parser.add_argument("--outdir", type=Path, default=repo_root / "MKR_result",
                        help="Output directory")
    args = parser.parse_args()

    aec_data = load_aec(args.aec)
    trans_data = load_translations(args.jsonl)
    bug_names = load_buglist(args.buglist, trans_data.keys())

    summary, details = compute(aec_data, trans_data, bug_names)

    # prepare output paths
    args.outdir.mkdir(parents=True, exist_ok=True)
    stem = args.jsonl.stem  # e.g., 20251128_15h_deepseek-v3_aec
    json_out = args.outdir / f"{stem}_mkr_mkp.json"
    txt_out = args.outdir / f"{stem}_summary.txt"

    json_out.write_text(
        json.dumps({"summary": summary, "details": details}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    txt_out.write_text(
        "\n".join(
            [
                f"Samples: {summary['samples']}",
                f"MKR_avg: {summary['MKR_avg']:.4f}",
                f"MKP_avg: {summary['MKP_avg']:.4f}",
                f"must_keep_len_avg: {summary['must_keep_len_avg']:.2f}",
                f"must_keep_len_median: {summary['must_keep_len_median']:.2f}",
            ]
        ),
        encoding="utf-8",
    )
    print("Done. Summary:", summary)


if __name__ == "__main__":
    main()
