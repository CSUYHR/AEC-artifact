#!/usr/bin/env python3
"""
AEC extraction test harness.

Purpose:
- Re-run AEC extraction without touching the original cached results.
- Collect workflow-facing statistics useful for deployment/integration discussion.

Outputs (under a fresh timestamped directory):
- aec_test_results.json
- aec_test_per_sample.csv
- aec_test_summary.json
- aec_test_summary.txt
- aec_test.log

Default output root:
- result/aec_extraction_test/
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple

import aiohttp
import pandas as pd
from dotenv import load_dotenv
from loguru import logger
from tqdm import tqdm

from aec_generator import DeepSeekAECGenerator

load_dotenv()
REPO_ROOT = Path(__file__).resolve().parent


class InstrumentedAECGenerator(DeepSeekAECGenerator):
    def __init__(self, api_key: str, output_dir: Path, base_url: str = "https://api.deepseek.com/v1"):
        self.output_dir = output_dir
        super().__init__(api_key=api_key, base_url=base_url)

        logger.remove()
        logger.add(output_dir / "aec_test.log", rotation="10 MB", level="INFO")
        logger.add(lambda msg: tqdm.write(msg, end=""), colorize=True)

    async def analyze_single_poc_with_metrics(
        self,
        session: aiohttp.ClientSession,
        poc_content: str,
        bug_id: str,
    ) -> Tuple[Dict, Dict]:
        system_prompt = """You are a senior exploit analyst. Read the given PoC/EXP and extract an accurate Attack Execution Context (AEC).

**Requirements**
1. Base your analysis strictly on the PoC content; avoid generic descriptions.
2. Explain concrete protocol primitives (HTTP headers, DB commands, RPC parameters, etc.).
3. Describe the real vulnerability trigger path instead of summarising it as “exec()”.
4. Record how the PoC proves success (sentinel files/strings, HTTP responses, DB rows, etc.). Do not invent evidence.

**Output Format**
=== AEC ANALYSIS ===
- Vulnerability Type: [CVE identifier + technical mechanism]
- Source: [attacker-controlled inputs, parameters, headers, files, etc.]
- Sink: [dangerous function, gadget chain, protocol action]
- Flow: [step-by-step data/control flow from Source to Sink]
- Semantic Requirements: [protocol fields, offsets, filenames, payload structures that MUST be preserved]
- Success Verification: [exact actions/responses/logs the PoC uses to confirm exploitation]

=== CONSTRAINTS_JSON ===
{
  "must_keep_literals": [
    "... literal strings that MUST appear verbatim in the translated exploit ..."
  ],
  "success_indicators": [
    "... sentinel files/strings/responses that indicate success on the TARGET side ..."
  ]
}

**Notes**
- If the PoC is for auth bypass/info-leak, describe that behaviour instead of turning it into RCE.
- Success indicators must come from the PoC (files like `/tmp/success`, HTTP body text, etc.); never fabricate them."""

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"请分析以下漏洞利用代码：\n\n{poc_content}"},
            ],
            "temperature": 0.1,
            "max_tokens": 2000,
        }

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

        started_at = time.time()
        http_statuses: List[int] = []
        error_messages: List[str] = []
        last_raw_response = ""

        for attempt in range(1, self.max_retries + 1):
            try:
                async with session.post(
                    f"{self.base_url}/chat/completions",
                    json=payload,
                    headers=headers,
                    timeout=self.request_timeout,
                ) as response:
                    http_statuses.append(int(response.status))

                    if response.status == 200:
                        result = await response.json()
                        content = result["choices"][0]["message"]["content"]
                        last_raw_response = content
                        analysis = self.parse_aec_response(content, bug_id)
                        return analysis, self.build_metrics(
                            bug_id=bug_id,
                            analysis=analysis,
                            attempts_used=attempt,
                            http_statuses=http_statuses,
                            error_messages=error_messages,
                            elapsed_sec=time.time() - started_at,
                            raw_response_len=len(content),
                        )

                    error_text = await response.text()
                    error_messages.append(f"HTTP {response.status}: {error_text[:300]}")
                    logger.warning(
                        f"API调用失败 {bug_id} (attempt {attempt}/{self.max_retries}): "
                        f"{response.status} - {error_text}"
                    )
                    if attempt == self.max_retries:
                        analysis = self.create_error_result(bug_id, f"API错误: {response.status}")
                        return analysis, self.build_metrics(
                            bug_id=bug_id,
                            analysis=analysis,
                            attempts_used=attempt,
                            http_statuses=http_statuses,
                            error_messages=error_messages,
                            elapsed_sec=time.time() - started_at,
                            raw_response_len=len(last_raw_response),
                        )

            except asyncio.TimeoutError:
                error_messages.append("Timeout")
                logger.warning(f"API调用超时 {bug_id} (attempt {attempt}/{self.max_retries})")
                if attempt == self.max_retries:
                    analysis = self.create_error_result(bug_id, "API调用超时")
                    return analysis, self.build_metrics(
                        bug_id=bug_id,
                        analysis=analysis,
                        attempts_used=attempt,
                        http_statuses=http_statuses,
                        error_messages=error_messages,
                        elapsed_sec=time.time() - started_at,
                        raw_response_len=len(last_raw_response),
                    )
            except Exception as e:
                error_messages.append(str(e))
                logger.warning(f"分析失败 {bug_id} (attempt {attempt}/{self.max_retries}): {str(e)}")
                if attempt == self.max_retries:
                    analysis = self.create_error_result(bug_id, f"异常: {str(e)}")
                    return analysis, self.build_metrics(
                        bug_id=bug_id,
                        analysis=analysis,
                        attempts_used=attempt,
                        http_statuses=http_statuses,
                        error_messages=error_messages,
                        elapsed_sec=time.time() - started_at,
                        raw_response_len=len(last_raw_response),
                    )

            await asyncio.sleep(2 * attempt)

        analysis = self.create_error_result(bug_id, "未知错误")
        return analysis, self.build_metrics(
            bug_id=bug_id,
            analysis=analysis,
            attempts_used=self.max_retries,
            http_statuses=http_statuses,
            error_messages=error_messages,
            elapsed_sec=time.time() - started_at,
            raw_response_len=len(last_raw_response),
        )

    @staticmethod
    def build_metrics(
        bug_id: str,
        analysis: Dict,
        attempts_used: int,
        http_statuses: List[int],
        error_messages: List[str],
        elapsed_sec: float,
        raw_response_len: int,
    ) -> Dict:
        constraints = analysis.get("constraints") or {}
        must_keep = constraints.get("must_keep_literals") or []
        success_indicators = constraints.get("success_indicators") or []

        descriptive_fields = [
            "vulnerability_type",
            "source",
            "sink",
            "flow",
            "semantic_requirements",
            "success_verification",
        ]
        unknown_field_count = sum(1 for field in descriptive_fields if analysis.get(field) == "未知")

        return {
            "bug_id": bug_id,
            "status": analysis.get("status", "unknown"),
            "attempts_used": int(attempts_used),
            "retries_used": int(max(0, attempts_used - 1)),
            "http_statuses": http_statuses,
            "error_messages": error_messages,
            "elapsed_sec": float(elapsed_sec),
            "raw_response_len": int(raw_response_len),
            "constraints_present": bool(constraints),
            "must_keep_count": int(len(must_keep)),
            "success_indicator_count": int(len(success_indicators)),
            "must_keep_nonempty": bool(must_keep),
            "success_indicators_nonempty": bool(success_indicators),
            "unknown_field_count": int(unknown_field_count),
            "descriptive_fields_complete": unknown_field_count == 0,
        }

    async def process_dataset_with_metrics(
        self,
        dataset_root: Path,
        output_dir: Path,
        max_concurrent: int = 5,
        limit: int | None = None,
    ) -> Tuple[Dict, List[Dict], Dict]:
        results: Dict = {}
        per_sample_metrics: List[Dict] = []
        semaphore = asyncio.Semaphore(max_concurrent)

        bug_info_list = []
        logger.info("开始扫描数据集...")
        for protocol_dir in dataset_root.iterdir():
            if not protocol_dir.is_dir():
                continue
            for bug_dir in protocol_dir.iterdir():
                if not bug_dir.is_dir():
                    continue

                poc_file, debug_info = self.find_poc_files(bug_dir)
                if not poc_file:
                    logger.warning(f"跳过 {protocol_dir.name}/{bug_dir.name}: {debug_info}")
                    continue

                try:
                    with open(poc_file, "r", encoding="utf-8", errors="ignore") as f:
                        poc_content = f.read().strip()
                    if not poc_content:
                        logger.warning(f"跳过 {protocol_dir.name}/{bug_dir.name}: POC文件为空")
                        continue
                    bug_info_list.append(
                        {
                            "key": f"{protocol_dir.name}_{bug_dir.name}",
                            "protocol": protocol_dir.name,
                            "bug": bug_dir.name,
                            "poc_content": poc_content,
                            "poc_file": str(poc_file),
                            "debug_info": debug_info,
                        }
                    )
                except Exception as e:
                    logger.error(f"读取POC失败 {protocol_dir.name}/{bug_dir.name}: {e}")

        bug_info_list = sorted(bug_info_list, key=lambda x: x["key"])
        if limit is not None:
            bug_info_list = bug_info_list[:limit]

        logger.info(f"找到 {len(bug_info_list)} 个有效POC样本")

        async def process_one(session: aiohttp.ClientSession, bug_info: Dict) -> None:
            async with semaphore:
                bug_key = bug_info["key"]
                try:
                    analysis, metrics = await self.analyze_single_poc_with_metrics(
                        session,
                        bug_info["poc_content"],
                        bug_key,
                    )
                    results[bug_key] = {
                        "protocol": bug_info["protocol"],
                        "bug": bug_info["bug"],
                        "poc_file": bug_info["poc_file"],
                        "aec_analysis": analysis,
                        "test_metrics": metrics,
                        "timestamp": time.time(),
                        "debug_info": bug_info["debug_info"],
                    }
                    per_sample_metrics.append(metrics)

                    if analysis.get("status") == "success":
                        logger.success(
                            f"✓ 完成: {bug_key} "
                            f"(attempts={metrics['attempts_used']}, must_keep={metrics['must_keep_count']})"
                        )
                    elif analysis.get("status") == "needs_review":
                        logger.warning(
                            f"△ 需复核: {bug_key} "
                            f"(attempts={metrics['attempts_used']}, unknown_fields={metrics['unknown_field_count']})"
                        )
                    else:
                        logger.error(f"✗ 失败: {bug_key} (attempts={metrics['attempts_used']})")

                    await asyncio.sleep(1)
                except Exception as e:
                    logger.error(f"处理异常 {bug_key}: {e}")
                    analysis = self.create_error_result(bug_key, str(e))
                    metrics = self.build_metrics(
                        bug_id=bug_key,
                        analysis=analysis,
                        attempts_used=self.max_retries,
                        http_statuses=[],
                        error_messages=[str(e)],
                        elapsed_sec=0.0,
                        raw_response_len=0,
                    )
                    results[bug_key] = {
                        "protocol": bug_info["protocol"],
                        "bug": bug_info["bug"],
                        "poc_file": bug_info["poc_file"],
                        "aec_analysis": analysis,
                        "test_metrics": metrics,
                        "timestamp": time.time(),
                        "debug_info": bug_info["debug_info"],
                    }
                    per_sample_metrics.append(metrics)

        async with aiohttp.ClientSession() as session:
            tasks = [process_one(session, bug_info) for bug_info in bug_info_list]
            for future in tqdm(asyncio.as_completed(tasks), total=len(tasks), desc="AEC测试抽取"):
                await future

        summary = summarize_metrics(per_sample_metrics)
        save_outputs(output_dir, results, per_sample_metrics, summary)
        return results, per_sample_metrics, summary


def summarize_metrics(per_sample_metrics: List[Dict]) -> Dict:
    if not per_sample_metrics:
        return {}

    df = pd.DataFrame(per_sample_metrics)
    attempts_counter = Counter(df["attempts_used"].tolist())
    status_counter = Counter(df["status"].tolist())

    summary = {
        "total_samples": int(len(df)),
        "status_counts": dict(status_counter),
        "success_rate": float((df["status"] == "success").mean()),
        "success_or_needs_review_rate": float(df["status"].isin(["success", "needs_review"]).mean()),
        "one_shot_rate": float((df["attempts_used"] == 1).mean()),
        "retry_trigger_rate": float((df["attempts_used"] > 1).mean()),
        "avg_attempts_per_exploit": float(df["attempts_used"].mean()),
        "avg_retries_per_exploit": float(df["retries_used"].mean()),
        "median_attempts_per_exploit": float(df["attempts_used"].median()),
        "attempt_distribution": {str(k): int(v) for k, v in sorted(attempts_counter.items())},
        "constraints_present_rate": float(df["constraints_present"].mean()),
        "must_keep_nonempty_rate": float(df["must_keep_nonempty"].mean()),
        "success_indicators_nonempty_rate": float(df["success_indicators_nonempty"].mean()),
        "avg_must_keep_count": float(df["must_keep_count"].mean()),
        "median_must_keep_count": float(df["must_keep_count"].median()),
        "avg_success_indicator_count": float(df["success_indicator_count"].mean()),
        "median_success_indicator_count": float(df["success_indicator_count"].median()),
        "descriptive_fields_complete_rate": float(df["descriptive_fields_complete"].mean()),
        "avg_unknown_field_count": float(df["unknown_field_count"].mean()),
        "avg_elapsed_sec": float(df["elapsed_sec"].mean()),
        "median_elapsed_sec": float(df["elapsed_sec"].median()),
    }

    success_df = df[df["status"] == "success"]
    if not success_df.empty:
        summary["success_only_one_shot_rate"] = float((success_df["attempts_used"] == 1).mean())
        summary["success_only_avg_attempts"] = float(success_df["attempts_used"].mean())

    return summary


def save_outputs(output_dir: Path, results: Dict, per_sample_metrics: List[Dict], summary: Dict) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    results_path = output_dir / "aec_test_results.json"
    per_sample_csv_path = output_dir / "aec_test_per_sample.csv"
    summary_json_path = output_dir / "aec_test_summary.json"
    summary_txt_path = output_dir / "aec_test_summary.txt"

    with open(results_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    pd.DataFrame(per_sample_metrics).sort_values("bug_id").to_csv(per_sample_csv_path, index=False, encoding="utf-8")

    with open(summary_json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    lines = [
        f"total_samples: {summary.get('total_samples', 0)}",
        f"success_rate: {summary.get('success_rate', 0.0):.4f}",
        f"success_or_needs_review_rate: {summary.get('success_or_needs_review_rate', 0.0):.4f}",
        f"one_shot_rate: {summary.get('one_shot_rate', 0.0):.4f}",
        f"retry_trigger_rate: {summary.get('retry_trigger_rate', 0.0):.4f}",
        f"avg_attempts_per_exploit: {summary.get('avg_attempts_per_exploit', 0.0):.4f}",
        f"avg_retries_per_exploit: {summary.get('avg_retries_per_exploit', 0.0):.4f}",
        f"constraints_present_rate: {summary.get('constraints_present_rate', 0.0):.4f}",
        f"must_keep_nonempty_rate: {summary.get('must_keep_nonempty_rate', 0.0):.4f}",
        f"success_indicators_nonempty_rate: {summary.get('success_indicators_nonempty_rate', 0.0):.4f}",
        f"avg_must_keep_count: {summary.get('avg_must_keep_count', 0.0):.4f}",
        f"avg_success_indicator_count: {summary.get('avg_success_indicator_count', 0.0):.4f}",
        f"descriptive_fields_complete_rate: {summary.get('descriptive_fields_complete_rate', 0.0):.4f}",
        f"avg_unknown_field_count: {summary.get('avg_unknown_field_count', 0.0):.4f}",
        f"avg_elapsed_sec: {summary.get('avg_elapsed_sec', 0.0):.4f}",
        f"median_elapsed_sec: {summary.get('median_elapsed_sec', 0.0):.4f}",
        f"attempt_distribution: {summary.get('attempt_distribution', {})}",
        f"status_counts: {summary.get('status_counts', {})}",
    ]
    with open(summary_txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    logger.info(f"测试结果保存至: {results_path}")
    logger.info(f"样本指标保存至: {per_sample_csv_path}")
    logger.info(f"摘要保存至: {summary_json_path}")
    logger.info(f"摘要文本保存至: {summary_txt_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="AEC extraction test harness with instrumentation")
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=REPO_ROOT / "data" / "dataset_135",
        help="Dataset root to scan",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=REPO_ROOT / "result" / "aec_extraction_test",
        help="Root directory for test outputs; a timestamped subdirectory will be created",
    )
    parser.add_argument(
        "--max-concurrent",
        type=int,
        default=5,
        help="Maximum concurrent API requests",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional limit on the number of exploits to test",
    )
    parser.add_argument(
        "--api-key",
        type=str,
        default=os.getenv("DEEPSEEK_API_KEY", ""),
        help="DeepSeek API key; defaults to DEEPSEEK_API_KEY env var",
    )
    parser.add_argument(
        "--base-url",
        type=str,
        default="https://api.deepseek.com/v1",
        help="API base URL",
    )
    args = parser.parse_args()

    if not args.api_key:
        raise RuntimeError("Missing API key. Set DEEPSEEK_API_KEY or pass --api-key.")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = args.output_root / timestamp
    output_dir.mkdir(parents=True, exist_ok=True)

    generator = InstrumentedAECGenerator(
        api_key=args.api_key,
        output_dir=output_dir,
        base_url=args.base_url,
    )
    asyncio.run(
        generator.process_dataset_with_metrics(
            dataset_root=args.dataset_root,
            output_dir=output_dir,
            max_concurrent=args.max_concurrent,
            limit=args.limit,
        )
    )


if __name__ == "__main__":
    main()
