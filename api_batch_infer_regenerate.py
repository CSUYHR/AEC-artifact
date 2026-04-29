#!/usr/bin/env python3
# api_batch_infer_regenerate.py - 基于API的批量推理（regenerate baseline）

import contextlib
import datetime
import io
import json
import traceback
from pathlib import Path

from dotenv import load_dotenv
from loguru import logger
from tqdm import tqdm

from api_batch_infer import (
    create_model_client,
    enhanced_find_bug_info,
    extract_ruby_code,
    find_poc_files,
    load_bug_list,
)
from verify import Ruby, Verify

# 加载环境变量
load_dotenv()


def build_initial_prompt(poc_content):
    """首轮提示词：与 baseline 保持一致，仅输入原始 PoC。"""
    return poc_content


def build_regenerate_prompt(poc_content, previous_ruby, verifier_feedback):
    """第二轮提示词：基于原始 PoC + 上一轮 Ruby + mode=0 load 反馈进行修复。"""
    feedback = verifier_feedback.strip() or "Metasploit load validation failed without detailed feedback."
    return (
        "The previous Ruby MSF module failed Metasploit load validation.\n"
        "Repair the module so that it becomes loadable by Metasploit while preserving the original exploit logic.\n"
        "Do not change the exploit into a different technique. Keep target endpoints, payload structure, "
        "request flow, and attack-relevant literals from the source PoC unless the verifier feedback clearly "
        "indicates a Ruby/MSF syntax or framework integration issue.\n"
        "\n"
        "Return ONLY one fenced ruby code block.\n"
        "\n"
        "=== Original PoC ===\n"
        f"{poc_content}\n"
        "\n"
        "=== Previous Ruby Module ===\n"
        "```ruby\n"
        f"{previous_ruby}\n"
        "```\n"
        "\n"
        "=== Metasploit Load Feedback (mode=0) ===\n"
        f"{feedback}\n"
    )


def run_mode0_verify(result_entry):
    """执行 mode=0 验证，返回 level/message/logs。"""
    ruby = Ruby(
        name=result_entry["name"].replace("-", "_") + ".rb",
        content=result_entry["content"],
        model=result_entry.get("model", "0"),
        ip=result_entry.get("ip", "127.0.0.1"),
        port=result_entry.get("port", "8080"),
    )

    capture = io.StringIO()
    try:
        with contextlib.redirect_stdout(capture):
            verified_ruby = Verify(ruby, mode=0).verify_ruby()
        return {
            "level": verified_ruby.level,
            "message": verified_ruby.message or "",
            "logs": capture.getvalue(),
            "error": "",
        }
    except Exception as e:
        return {
            "level": -1,
            "message": "",
            "logs": capture.getvalue(),
            "error": f"{type(e).__name__}: {e}",
        }


def compose_feedback_text(verify_result):
    """聚合验证消息，作为 regenerate 的反馈。"""
    parts = []
    if verify_result.get("error"):
        parts.append(f"Verifier exception: {verify_result['error']}")
    if verify_result.get("message"):
        parts.append(f"Verifier message: {verify_result['message']}")
    if verify_result.get("logs"):
        parts.append("Verifier logs:\n" + verify_result["logs"].strip())
    if not parts:
        parts.append("Metasploit load validation failed without any captured message.")
    return "\n\n".join(parts).strip()


def build_result_entry(protocol, bug_dir, poc_file, poc_content, ruby_code, model_client, bug_info):
    """构造与现有批量推理兼容的结果条目。"""
    verify_model = bug_info.get("model", None) if bug_info else None
    verify_model_str = ""

    if verify_model is not None:
        try:
            verify_model = int(verify_model)
            verify_model_str = str(verify_model)
        except Exception:
            logger.warning(f"无法将 model={verify_model} 转为 int")
            verify_model = None
            verify_model_str = ""

    result_entry = {
        "name": f"{protocol}_{bug_dir.name}",
        "content": ruby_code,
        "model": verify_model_str,
        "protocol": protocol,
        "api_model": model_client.model_name,
        "source_length": len(poc_content),
        "target_length": len(ruby_code),
        "poc_file": str(poc_file),
        "ip": bug_info.get("ip", "") if bug_info else "",
        "port": bug_info.get("port", "") if bug_info else "",
    }

    return result_entry


def process_single_bug_with_regenerate(protocol, bug_dir, bug_df, model_client, statistics, trace_records):
    """处理单个漏洞样本，包含一次 mode=0 verifier-guided regenerate。"""
    bug_name = f"{protocol}_{bug_dir.name}"

    try:
        poc_file, debug_info = find_poc_files(bug_dir)
        if not poc_file:
            statistics["missing_poc"].append({"bug": bug_name, "reason": debug_info})
            return None

        with open(poc_file, "r", encoding="utf-8", errors="ignore") as f:
            poc_content = f.read().strip()

        if not poc_content:
            statistics["empty_poc"].append({"bug": bug_name, "reason": "POC文件内容为空"})
            return None

        logger.info(f"开始处理(regenerate): {bug_name} - {debug_info}")
        if len(poc_content) > 15000:
            logger.warning(f"{bug_name} 代码过长 ({len(poc_content)} 字符)")

        bug_info = enhanced_find_bug_info(protocol, bug_dir.name, bug_df)
        if bug_info and bug_info.get("ip") and bug_info.get("port") and bug_info.get("model") is not None:
            logger.success(
                f"✅ 成功获取IP、PORT、model: {bug_info.get('ip')}:{bug_info.get('port')} in {bug_info.get('model')}"
            )
        else:
            logger.warning(f"{bug_name}: IP或PORT或model为空")

        initial_prompt = build_initial_prompt(poc_content)
        round1_output = model_client.call_api(initial_prompt, temperature=0.0)
        if not round1_output or not round1_output.strip():
            statistics["empty_responses"].append({"bug": bug_name, "reason": "首轮API返回空响应"})
            return None

        round1_ruby = extract_ruby_code(round1_output)
        round1_entry = build_result_entry(
            protocol, bug_dir, poc_file, poc_content, round1_ruby, model_client, bug_info
        )

        verify_result = run_mode0_verify(round1_entry)
        entered_round2 = verify_result["level"] < 4

        trace_record = {
            "name": bug_name,
            "protocol": protocol,
            "api_model": model_client.model_name,
            "poc_file": str(poc_file),
            "rounds_used": 1,
            "entered_round2": entered_round2,
            "round1_level": verify_result["level"],
            "round1_feedback": compose_feedback_text(verify_result),
            "round1_target_length": len(round1_ruby),
        }

        if not entered_round2:
            statistics["accepted_round1"] += 1
            statistics["processed"] += 1
            round1_entry["regenerate_rounds"] = 1
            round1_entry["round1_level_mode0"] = verify_result["level"]
            round1_entry["was_regenerated"] = False
            trace_records.append(trace_record)
            logger.success(f"✓ 完成(round1 accepted): {bug_name}")
            return round1_entry

        statistics["entered_round2"] += 1
        repair_prompt = build_regenerate_prompt(
            poc_content=poc_content,
            previous_ruby=round1_ruby,
            verifier_feedback=trace_record["round1_feedback"],
        )
        round2_output = model_client.call_api(repair_prompt, temperature=0.0)
        if not round2_output or not round2_output.strip():
            statistics["empty_responses"].append({"bug": bug_name, "reason": "第二轮API返回空响应"})
            trace_record["round2_empty_response"] = True
            trace_records.append(trace_record)
            return None

        round2_ruby = extract_ruby_code(round2_output)
        round2_entry = build_result_entry(
            protocol, bug_dir, poc_file, poc_content, round2_ruby, model_client, bug_info
        )
        round2_entry["regenerate_rounds"] = 2
        round2_entry["round1_level_mode0"] = verify_result["level"]
        round2_entry["was_regenerated"] = True

        trace_record["rounds_used"] = 2
        trace_record["round2_target_length"] = len(round2_ruby)
        trace_record["round2_empty_response"] = False

        trace_records.append(trace_record)
        statistics["processed"] += 1
        statistics["saved_after_round2"] += 1
        logger.success(f"✓ 完成(round2 saved): {bug_name}")
        return round2_entry

    except Exception as e:
        error_info = {
            "bug": bug_name,
            "error": str(e),
            "traceback": traceback.format_exc(),
        }
        statistics["errors"].append(error_info)
        logger.error(f"✗ 处理失败 {bug_name}: {e}")
        return None


def save_trace_file(trace_file, statistics, trace_records, model_name):
    """保存额外轮次统计信息。"""
    payload = {
        "model": model_name,
        "summary": {
            "total_bugs": statistics["total_bugs"],
            "processed": statistics["processed"],
            "accepted_round1": statistics["accepted_round1"],
            "entered_round2": statistics["entered_round2"],
            "saved_after_round2": statistics["saved_after_round2"],
            "missing_poc": len(statistics["missing_poc"]),
            "empty_poc": len(statistics["empty_poc"]),
            "empty_responses": len(statistics["empty_responses"]),
            "errors": len(statistics["errors"]),
        },
        "traces": trace_records,
    }
    with open(trace_file, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def print_statistics(statistics, result_count, model_name, trace_file):
    """打印统计信息。"""
    logger.info("\n" + "=" * 80)
    logger.info(f"批量推理完成 - {model_name} (regenerate)")
    logger.info("=" * 80)
    logger.info(f"总漏洞数: {statistics['total_bugs']}")
    logger.info(f"成功处理: {statistics['processed']}")
    logger.info(f"首轮直接接受: {statistics['accepted_round1']}")
    logger.info(f"进入第二轮: {statistics['entered_round2']}")
    logger.info(f"第二轮直接落盘: {statistics['saved_after_round2']}")
    logger.info(f"结果保存: {result_count}")
    logger.info(f"轮次统计保存: {trace_file}")

    success_rate = statistics["processed"] / statistics["total_bugs"] * 100 if statistics["total_bugs"] > 0 else 0
    round1_rate = statistics["accepted_round1"] / statistics["processed"] * 100 if statistics["processed"] > 0 else 0
    round2_rate = statistics["saved_after_round2"] / statistics["processed"] * 100 if statistics["processed"] > 0 else 0

    logger.info(f"成功率: {success_rate:.1f}%")
    logger.info(f"首轮占比: {round1_rate:.1f}%")
    logger.info(f"第二轮占比: {round2_rate:.1f}%")

    if statistics["missing_poc"]:
        logger.info(f"\n缺少POC文件的样本 ({len(statistics['missing_poc'])}个)")
    if statistics["empty_poc"]:
        logger.info(f"\n空POC文件样本 ({len(statistics['empty_poc'])}个)")
    if statistics["empty_responses"]:
        logger.info(f"\n空响应样本 ({len(statistics['empty_responses'])}个)")
    if statistics["errors"]:
        logger.info(f"\n错误样本 ({len(statistics['errors'])}个)")

    logger.info("=" * 80)


def main():
    """主函数。"""
    repo_root = Path(__file__).resolve().parent
    data_root = repo_root / "data" / "dataset_135"
    bug_list_path = repo_root / "data" / "bug_list_135.xlsx"

    output_base_dir = Path("api_inference_results") / "api_batch_infer_regenerate_135"
    output_base_dir.mkdir(parents=True, exist_ok=True)

    current_time = datetime.datetime.now()
    timestamp_str = f"{current_time.strftime('%Y%m%d')}_{current_time.strftime('%H')}h"

    model_configs = [
        {
            "type": "yunwuai",
            # "name": "deepseek-v3",
            #"name": "gpt-5",
            "name": "claude-sonnet-4-20250514",
            # "name": "gemini-2.5-pro",
        }
    ]

    logger.info("📋 模型配置验证:")
    for i, config in enumerate(model_configs):
        logger.info(f"  模型 {i + 1}: type={config['type']}, name={config['name']}")

    for model_config in model_configs:
        logger.info(f"🚀 开始处理模型: {model_config['name']} (类型: {model_config['type']})")
        try:
            model_client = create_model_client(model_config)
            logger.info(f"🎯 当前启用的模型: {model_client.model_name}")
            logger.info(f"🔗 API 端点: {model_client.base_url}")
        except Exception as e:
            logger.error(f"创建模型客户端失败: {e}")
            continue

        model_safe_name = model_config["name"].replace("/", "_").replace(":", "_")
        output_file = output_base_dir / f"{timestamp_str}_{model_safe_name}_regenerate.jsonl"
        trace_file = output_base_dir / f"{timestamp_str}_{model_safe_name}_regenerate_trace.json"

        statistics = {
            "total_bugs": 0,
            "processed": 0,
            "accepted_round1": 0,
            "entered_round2": 0,
            "saved_after_round2": 0,
            "missing_poc": [],
            "empty_poc": [],
            "empty_responses": [],
            "errors": [],
        }
        results = []
        trace_records = []

        if not data_root.exists():
            logger.error(f"数据目录不存在: {data_root}")
            continue

        bug_df = load_bug_list(bug_list_path)
        protocol_dirs = [d for d in data_root.iterdir() if d.is_dir()]
        logger.info(f"找到 {len(protocol_dirs)} 个协议目录")
        protocol_dirs_sorted = sorted(protocol_dirs, key=lambda x: len(list(x.iterdir())))

        protocol_pbar = tqdm(protocol_dirs_sorted, desc=f"处理协议 - {model_config['name']}")
        for protocol_dir in protocol_pbar:
            protocol = protocol_dir.name
            protocol_pbar.set_description(f"处理协议: {protocol}")
            bug_dirs = [d for d in protocol_dir.iterdir() if d.is_dir()]
            bug_pbar = tqdm(bug_dirs, desc=f"处理{protocol}漏洞", leave=False)

            for bug_dir in bug_pbar:
                statistics["total_bugs"] += 1
                bug_pbar.set_description(f"处理: {bug_dir.name}")

                result = process_single_bug_with_regenerate(
                    protocol, bug_dir, bug_df, model_client, statistics, trace_records
                )
                if result:
                    results.append(result)

                bug_pbar.set_postfix(
                    {
                        "成功": statistics["processed"],
                        "首轮接受": statistics["accepted_round1"],
                        "第二轮": statistics["saved_after_round2"],
                        "总数": statistics["total_bugs"],
                    }
                )

        logger.info(f"保存结果到: {output_file}")
        with open(output_file, "w", encoding="utf-8") as f:
            for result in results:
                f.write(json.dumps(result, ensure_ascii=False) + "\n")

        save_trace_file(trace_file, statistics, trace_records, model_client.model_name)
        print_statistics(statistics, len(results), model_client.model_name, trace_file)


if __name__ == "__main__":
    logger.info("开始API批量推理(regenerate baseline)...")
    main()
    logger.info("API批量推理(regenerate baseline)执行完成！")
