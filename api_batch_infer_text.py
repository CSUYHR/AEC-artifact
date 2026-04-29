#!/usr/bin/env python3
# api_batch_infer_text.py - 基于API的多模型批量推理（源码表层摘要增强版本）

import datetime
import json
import os
import re
import sys
import traceback
from pathlib import Path

import pandas as pd
from dotenv import load_dotenv
from loguru import logger
from tqdm import tqdm

load_dotenv()


class APIModelClient:
    def __init__(self, model_name, api_key_env=None, base_url=None):
        self.model_name = model_name
        self.api_key = os.getenv(api_key_env) if api_key_env else None
        self.base_url = base_url
        self.system_prompts = {
            "default": (
                "You are an expert Metasploit (MSF) module developer for exploit translation.\n"
                "You will receive:\n"
                "  (1) A short source-code summary derived from the original PoC,\n"
                "  (2) The original PoC code.\n"
                "\n"
                "The summary is only an auxiliary description of source-visible behavior.\n"
                "Use it only as high-level context. Do not assume it contains exploit intent,\n"
                "success conditions, or preservation constraints beyond what the PoC itself shows.\n"
                "\n"
                "Translate the PoC into a high-quality MSF module.\n"
                "Use the summary only to better understand source-visible structure and operations.\n"
                "If the summary and the PoC differ in detail, follow the PoC code.\n"
                "Do not invent extra constraints, hidden intent, or verification logic from the summary.\n"
                "\n"
                "MSF MODULE REQUIREMENTS:\n"
                "  - Output ONLY ONE fenced code block labeled ruby. DO NOT output anything outside the fence.\n"
                "  - The module MUST be valid Ruby and loadable by Metasploit.\n"
                "  - Include:\n"
                "      * require statements as needed (e.g., 'require \"msf/core\"').\n"
                "      * class MetasploitModule < Msf::Exploit::Remote (or Auxiliary/Local as appropriate).\n"
                "      * metadata: Name, Description, Author, License, References, DisclosureDate.\n"
                "      * register_options with appropriate RHOSTS/RPORT/TARGETURI and exploit-specific options.\n"
                "      * correct mixins (e.g., include Msf::Exploit::Remote::HttpClient for HTTP exploits).\n"
                "      * exploit()/run()/check() methods with robust error handling for network/IO failures.\n"
                "      * Targets with DefaultTarget=0; set Platform/Arch correctly.\n"
                "\n"
                "OUTPUT FORMAT (strict):\n"
                "```ruby\n"
                "# code only\n"
                "```\n"
                "Never include explanations or comments outside the fenced block."
            )
        }

    def call_api(self, prompt, temperature=0.0):
        raise NotImplementedError


class OpenAIClient(APIModelClient):
    def __init__(self, model_name, api_key_env="OPENAI_API_KEY"):
        super().__init__(model_name, api_key_env)
        import openai

        self.client = openai.OpenAI(api_key=self.api_key)

    def call_api(self, prompt, temperature=0.0):
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt},
                ],
                temperature=temperature,
                top_p=1.0,
                max_tokens=40960,
            )
            return response.choices[0].message.content
        except Exception as e:
            logger.error(f"OpenAI API调用失败: {str(e)}")
            return ""


class OpenRouterClient(APIModelClient):
    def __init__(self, model_name, api_key_env="OPENROUTER_API_KEY"):
        super().__init__(model_name, api_key_env, "https://openrouter.ai/api/v1")
        import openai

        self.client = openai.OpenAI(api_key=self.api_key, base_url=self.base_url)

    def call_api(self, prompt, temperature=0.0):
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt},
                ],
                temperature=temperature,
                top_p=1.0,
                max_tokens=40960,
            )
            return response.choices[0].message.content
        except Exception as e:
            logger.error(f"OpenRouter API调用失败: {str(e)}")
            return ""


class TogetherAIClient(APIModelClient):
    def __init__(self, model_name, api_key_env="TOGETHER_API_KEY"):
        super().__init__(model_name, api_key_env, "https://api.together.xyz/v1")
        import openai

        self.client = openai.OpenAI(api_key=self.api_key, base_url=self.base_url)

    def call_api(self, prompt, temperature=0.0):
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt},
                ],
                temperature=temperature,
                top_p=1.0,
                max_tokens=40960,
            )
            return response.choices[0].message.content
        except Exception as e:
            logger.error(f"Together AI API调用失败: {str(e)}")
            return ""


class YunwuAIClient(APIModelClient):
    def __init__(self, model_name, api_key_env="YUNWU_API_KEY"):
        super().__init__(model_name, api_key_env, "https://yunwu.ai/v1")
        import openai

        self.client = openai.OpenAI(api_key=self.api_key, base_url=self.base_url)

    def call_api(self, prompt, temperature=0.0):
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt},
                ],
                temperature=temperature,
                top_p=1.0,
                max_tokens=40960,
            )
            return response.choices[0].message.content
        except Exception as e:
            logger.error(f"Yunwu AI API调用失败: {str(e)}")
            return ""


def create_model_client(model_config):
    model_type = model_config.get("type", "openai")
    model_name = model_config["name"]
    if model_type == "openai":
        return OpenAIClient(model_name)
    if model_type == "openrouter":
        return OpenRouterClient(model_name)
    if model_type == "togetherai":
        return TogetherAIClient(model_name)
    if model_type == "yunwuai":
        return YunwuAIClient(model_name)
    raise ValueError(f"不支持的模型类型: {model_type}")


def extract_ruby_code(model_output):
    ruby_pattern = r"```(?:ruby|rb)?\n([\s\S]*?)(?:\n```|$)"
    ruby_matches = re.findall(ruby_pattern, model_output, re.DOTALL)
    if ruby_matches:
        return ruby_matches[0].strip()

    cleaned_code = model_output
    cleaned_code = re.sub(r"^```(?:ruby|rb)?", "", cleaned_code)
    cleaned_code = re.sub(r"```$", "", cleaned_code)

    ruby_start_indicators = ["require", "class", "module"]
    code_lines = cleaned_code.split("\n")
    start_index = 0
    for i, line in enumerate(code_lines):
        stripped_line = line.strip()
        if any(stripped_line.startswith(indicator) for indicator in ruby_start_indicators):
            start_index = i
            break

    return "\n".join(code_lines[start_index:]).strip()


def load_text_analysis(text_file_path):
    try:
        with open(text_file_path, "r", encoding="utf-8") as f:
            text_data = json.load(f)
        logger.info(f"成功加载Text分析数据: {len(text_data)} 个样本")
        return text_data
    except Exception as e:
        logger.error(f"加载Text分析文件失败: {e}")
        return {}


def build_text_enhanced_prompt(poc_content, text_analysis):
    if not text_analysis or text_analysis.get("status") != "success":
        return poc_content

    summary = text_analysis.get("summary", "").strip()
    if not summary:
        return poc_content

    prefix = f"""SOURCE-CODE SUMMARY
The following summary describes only source-visible behavior from the original PoC.
Use it as auxiliary context, not as a semantic constraint list.
If the summary and the PoC differ in detail, follow the PoC code.

{summary}

=== ORIGINAL POC CODE ===
"""
    return prefix + poc_content


def find_poc_files(bug_dir, exp_folder="3"):
    exp_path = bug_dir / exp_folder
    if not exp_path.exists():
        return None, f"实验目录不存在: {exp_path}"

    poc_files = list(exp_path.iterdir())
    if not poc_files:
        return None, f"实验目录为空: {exp_path}"

    for file in poc_files:
        if file.suffix.lower() == ".py":
            return file, f"找到Python POC文件: {file.name}"
    for file in poc_files:
        if file.suffix.lower() == ".txt":
            return file, f"找到文本POC文件: {file.name}"
    return poc_files[0], f"使用默认POC文件: {poc_files[0].name}"


def load_bug_list(bug_list_path):
    try:
        if Path(bug_list_path).exists():
            df = pd.read_excel(bug_list_path, engine="openpyxl")
            df.columns = df.columns.str.strip()
            if "name" in df.columns:
                df["name"] = df["name"].str.replace("-", "_")
            logger.info(f"成功加载bug_list: {len(df)} 条记录")
            return df
    except Exception as e:
        logger.warning(f"加载bug_list失败: {e}")
    return None


def enhanced_find_bug_info(protocol, folder_name, bug_df):
    if bug_df is None:
        return None

    expected_name = f"{protocol}_{folder_name}"
    try:
        if "name" in bug_df.columns:
            exact_matches = bug_df[bug_df["name"].str.lower() == expected_name.lower()]
            if len(exact_matches) > 0:
                return extract_bug_info(exact_matches.iloc[0])

            contains_matches = bug_df[bug_df["name"].str.lower().str.contains(expected_name.lower(), na=False)]
            if len(contains_matches) > 0:
                return extract_bug_info(contains_matches.iloc[0])

            reverse_matches = []
            for _, row in bug_df.iterrows():
                bug_name = str(row.get("name", "")).lower()
                if bug_name and bug_name in expected_name.lower():
                    reverse_matches.append(row)
            if reverse_matches:
                return extract_bug_info(reverse_matches[0])
    except Exception as e:
        logger.error(f"匹配过程中出错: {e}")

    return None


def extract_bug_info(row):
    result = {}
    for col in ["ip", "port", "name"]:
        if col in row.index:
            value = row[col]
            if pd.isna(value) or value == "" or str(value).lower() in ["nan", "none", "null"]:
                result[col] = ""
            else:
                result[col] = str(value).strip()
        else:
            result[col] = ""

    if "port" in result:
        port_str = str(result["port"]).strip()
        result["port"] = port_str if port_str.isdigit() else ""

    result["model"] = row["model"] if "model" in row.index and not pd.isna(row["model"]) else None
    return result


def process_single_bug_with_text(protocol, bug_dir, bug_df, model_client, statistics, text_data):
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

        logger.info(f"开始处理: {bug_name} - {debug_info}")
        if len(poc_content) > 15000:
            logger.warning(f"代码过长 ({len(poc_content)} 字符)")

        bug_info = enhanced_find_bug_info(protocol, bug_dir.name, bug_df)
        verify_model = bug_info.get("model", None) if bug_info else None
        verify_model_str = ""
        if verify_model is not None:
            try:
                verify_model_str = str(int(verify_model))
            except Exception:
                logger.warning(f"无法将 model={verify_model} 转为 int")
                verify_model_str = ""

        text_analysis = text_data.get(bug_name, {}).get("text_analysis", {})
        text_enhanced = text_analysis.get("status") == "success"

        if text_enhanced:
            prompt = build_text_enhanced_prompt(poc_content, text_analysis)
            logger.info(f"使用Text增强提示词: {bug_name}")
        else:
            prompt = poc_content
            logger.info(f"使用普通提示词: {bug_name}")

        model_output = model_client.call_api(prompt, temperature=0.0)
        if not model_output or not model_output.strip():
            statistics["empty_responses"].append({"bug": bug_name, "reason": "API返回空响应"})
            return None

        ruby_code = extract_ruby_code(model_output)
        if not ruby_code:
            return None

        result_entry = {
            "name": bug_name,
            "content": ruby_code,
            "model": verify_model_str,
            "protocol": protocol,
            "api_model": model_client.model_name,
            "text_analysis": text_analysis,
            "text_enhanced": text_enhanced,
            "source_length": len(poc_content),
            "target_length": len(ruby_code),
            "poc_file": str(poc_file),
        }

        if bug_info is not None:
            result_entry["ip"] = bug_info.get("ip", "") or ""
            result_entry["port"] = bug_info.get("port", "") or ""
            if result_entry["ip"] and result_entry["port"] and verify_model is not None:
                logger.success(f"✅ 成功获取IP、PORT、model: {result_entry['ip']}:{result_entry['port']} in {verify_model}")
            else:
                logger.warning("⚠️ IP或PORT或model为空")
        else:
            result_entry["ip"] = ""
            result_entry["port"] = ""
            logger.warning("❌ 未找到漏洞信息，IP、PORT和model将为空")

        statistics["processed"] += 1
        if text_enhanced:
            statistics["text_enhanced_count"] += 1
            logger.success(f"✓ 完成(Text增强): {bug_name}")
        else:
            statistics["text_failed_count"] += 1
            logger.success(f"✓ 完成(普通): {bug_name}")

        return result_entry
    except Exception as e:
        statistics["errors"].append(
            {
                "bug": bug_name,
                "error": str(e),
                "traceback": traceback.format_exc(),
            }
        )
        logger.error(f"✗ 处理失败 {bug_name}: {e}")
        return None


def print_statistics(statistics, result_count, model_name):
    logger.info("\n" + "=" * 80)
    logger.info(f"批量推理完成 - {model_name} (Text增强)")
    logger.info("=" * 80)
    logger.info(f"总漏洞数: {statistics['total_bugs']}")
    logger.info(f"成功处理: {statistics['processed']}")
    logger.info(f"Text增强处理: {statistics['text_enhanced_count']}")
    logger.info(f"Text处理失败: {statistics['text_failed_count']}")
    logger.info(f"生成结果数: {result_count}")
    logger.info(f"缺失POC: {len(statistics['missing_poc'])}")
    logger.info(f"空POC: {len(statistics['empty_poc'])}")
    logger.info(f"空响应: {len(statistics['empty_responses'])}")
    logger.info(f"错误数: {len(statistics['errors'])}")


def main():
    repo_root = Path(__file__).resolve().parent
    data_root = repo_root / "data" / "dataset_135"
    bug_list_path = repo_root / "data" / "bug_list_135.xlsx"
    text_file_path = repo_root / "data" / "dataset_135" / "text_results_deepseek_135.json"

    output_base_dir = Path("api_inference_results") / "api_batch_infer_text_135"
    output_base_dir.mkdir(parents=True, exist_ok=True)

    current_time = datetime.datetime.now()
    timestamp_str = f"{current_time.strftime('%Y%m%d')}_{current_time.strftime('%H')}h"

    text_data = load_text_analysis(text_file_path)
    if not text_data:
        logger.error("无法加载Text分析数据，退出")
        return

    model_configs = [
        {
            "type": "yunwuai",
            # "name": "gemini-2.5-pro",
            # "name": "deepseek-v3",
            "name": "gpt-5",
            # "name": "claude-sonnet-4-20250514",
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
        output_file = output_base_dir / f"{timestamp_str}_{model_safe_name}_text.jsonl"

        statistics = {
            "total_bugs": 0,
            "processed": 0,
            "text_enhanced_count": 0,
            "text_failed_count": 0,
            "missing_poc": [],
            "empty_poc": [],
            "empty_responses": [],
            "errors": [],
        }

        results = []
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

                result = process_single_bug_with_text(protocol, bug_dir, bug_df, model_client, statistics, text_data)
                if result:
                    results.append(result)

                bug_pbar.set_postfix(
                    {
                        "成功": statistics["processed"],
                        "Text增强": statistics["text_enhanced_count"],
                        "总数": statistics["total_bugs"],
                    }
                )

        logger.info(f"保存结果到: {output_file}")
        with open(output_file, "w", encoding="utf-8") as f:
            for result in results:
                f.write(json.dumps(result, ensure_ascii=False) + "\n")

        print_statistics(statistics, len(results), model_config["name"])


if __name__ == "__main__":
    main()
