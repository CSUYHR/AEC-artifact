#!/usr/bin/env python3
# api_batch_infer_aec_ablation.py - AEC 消融版批量推理（支持关闭 F/S/C 组件）

import sys
import datetime
import os
from pathlib import Path
import json
import pandas as pd
import re
import traceback
import argparse
from tqdm import tqdm
from loguru import logger
from dotenv import load_dotenv

load_dotenv()


class APIModelClient:
    """统一API模型客户端"""

    def __init__(self, model_name, api_key_env=None, base_url=None):
        self.model_name = model_name
        self.api_key = os.getenv(api_key_env) if api_key_env else None
        self.base_url = base_url

        self.system_prompts = {
            "default": (
                "You are an expert Metasploit (MSF) module developer for exploit translation.\n"
                "You will receive:\n"
                "  (1) An ATTACK EXECUTION CONTEXT (AEC) summarizing the exploit,\n"
                "  (2) The original PoC code.\n"
                "\n"
                "AEC defines the *attack semantics* of the exploit:\n"
                "  - Vulnerability type, Source (attacker-controlled input), Sink (vulnerable operation),\n"
                "    and Flow (how data/control moves from Source to Sink).\n"
                "  - Semantic requirements: protocol fields, parameter names, headers, magic offsets,\n"
                "    filenames, payload structures that MUST be preserved.\n"
                "  - Machine constraints:\n"
                "      * must_keep_literals: strings that MUST appear verbatim in your MSF module\n"
                "      * success_indicators: conditions or strings that indicate successful exploitation\n"
                "\n"
                "Your job is to translate the PoC into a high-quality MSF module that strictly follows AEC.\n"
                "HARD CONSTRAINTS (from AEC):\n"
                "  - You MUST preserve all attack-critical details listed in AEC (especially must_keep_literals).\n"
                "  - Do NOT 'sanitize' or 'fix' the exploit: keep dangerous APIs, offsets, header names, etc.\n"
                "  - Do NOT replace PoC commands/encodings with generic defaults (e.g., payload.encoded/id). Use the literals given.\n"
                "  - Do NOT change the exploitation technique to a different pattern than the PoC+AEC describe.\n"
                "  - All strings in must_keep_literals must appear somewhere in the module where they are relevant.\n"
                "  - Follow the PoC's original verification workflow; do not remove or replace its sentinel outputs or side effects.\n"
                "\n"
                "SUCCESS VERIFICATION (use success_indicators):\n"
                "  - Treat success indicators as explicit evidence that must appear exactly as the PoC documents on the TARGET side.\n"
                "    Replicate those sentinels (files, HTTP strings, DB rows, etc.) and never invent extra local-only checks.\n"
                "  - Use standard MSF logging: print_status(), print_good(), print_error().\n"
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
        raise NotImplementedError("子类必须实现call_api方法")


class YunwuAIClient(APIModelClient):
    """Yunwu AI 客户端"""

    def __init__(self, model_name, api_key_env="YUNWU_API_KEY"):
        super().__init__(model_name, api_key_env, "https://yunwu.ai/v1")
        try:
            import openai
            self.client = openai.OpenAI(
                api_key=self.api_key,
                base_url=self.base_url
            )
        except ImportError:
            logger.error("请安装openai: pip install openai")
            raise

    def call_api(self, prompt, temperature=0.0):
        try:
            import openai

            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt}
                ],
                temperature=temperature,
                top_p=1.0,
                max_tokens=40960
            )

            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"Yunwu AI API调用失败: {str(e)}")
            return ""


def create_model_client(model_config):
    model_type = model_config.get("type", "yunwuai")
    model_name = model_config["name"]

    if model_type == "yunwuai":
        return YunwuAIClient(model_name)
    else:
        raise ValueError(f"不支持的模型类型: {model_type}")


def extract_ruby_code(model_output):
    """从模型输出中提取Ruby代码"""
    ruby_pattern = r"```(?:ruby|rb)?\n([\s\S]*?)(?:\n```|$)"
    ruby_matches = re.findall(ruby_pattern, model_output, re.DOTALL)

    if ruby_matches:
        return ruby_matches[0].strip()

    cleaned_code = model_output
    cleaned_code = re.sub(r"^```(?:ruby|rb)?", "", cleaned_code)
    cleaned_code = re.sub(r"```$", "", cleaned_code)

    ruby_start_indicators = ["require", "class", "module"]
    code_lines = cleaned_code.split('\n')
    start_index = 0

    for i, line in enumerate(code_lines):
        stripped_line = line.strip()
        if any(stripped_line.startswith(indicator) for indicator in ruby_start_indicators):
            start_index = i
            break

    cleaned_code = '\n'.join(code_lines[start_index:])
    return cleaned_code.strip()


def check_must_keep_literals(ruby_code: str, must_keep_literals: list) -> list:
    """Return a list of must_keep_literals that are missing from the generated Ruby code."""
    missing = []
    if not must_keep_literals:
        return missing
    for literal in must_keep_literals:
        if literal and literal not in ruby_code:
            missing.append(literal)
    return missing


def load_aec_analysis(aec_file_path):
    """加载AEC分析结果"""
    try:
        with open(aec_file_path, 'r', encoding='utf-8') as f:
            aec_data = json.load(f)
        logger.info(f"成功加载AEC分析数据: {len(aec_data)} 个样本")
        return aec_data
    except Exception as e:
        logger.error(f"加载AEC分析文件失败: {e}")
        return {}


def build_aec_enhanced_prompt(poc_content, aec_analysis, ablate_mode: int):
    """
    构建AEC增强的提示词，并按消融模式 ablate_mode 关闭 F/S/C:
      mode=0: 全部使用
      mode=1: without F (flow)：清空 source/sink/flow
      mode=2: without S (semantics)：清空 vulnerability_type/semantic_requirements/success_verification
      mode=3: without C (constraints)：清空 constraints
    """
    if not aec_analysis or aec_analysis.get('status') != 'success':
        return poc_content

    # 提取关键约束
    vuln_type = aec_analysis.get('vulnerability_type', '')
    semantic_reqs = aec_analysis.get('semantic_requirements', '')
    source = aec_analysis.get('source', '')
    sink = aec_analysis.get('sink', '')
    flow = aec_analysis.get('flow', '')
    success_verification = aec_analysis.get('success_verification', '')
    constraints = aec_analysis.get('constraints') or {}
    must_keep = constraints.get('must_keep_literals') or []
    success_indicators = constraints.get('success_indicators') or []

    # 应用消融
    if ablate_mode == 1:  # without F
        source = sink = flow = ''
    if ablate_mode == 2:  # without S
        vuln_type = semantic_reqs = success_verification = ''
    if ablate_mode == 3:  # without C
        must_keep = []
        success_indicators = []

    def dedup_list(items):
        seen = []
        for x in items:
            s = str(x)
            if s not in seen:
                seen.append(s)
        return seen

    def format_list(items):
        if not items:
            return "[]"
        return "\n  - " + "\n  - ".join(dedup_list(items))

    must_keep_dedup = dedup_list(must_keep)
    must_keep_text = format_list(must_keep_dedup)
    success_text = format_list(success_indicators)

    if must_keep_dedup:
        literal_block = "MUST_KEEP_LITERAL_BLOCK (copy verbatim into Ruby code — do NOT alter encoding/casing/spaces):\n" + \
                        "\n".join(f"{idx+1}. {lit}" for idx, lit in enumerate(must_keep_dedup))
    else:
        literal_block = "MUST_KEEP_LITERAL_BLOCK: []"

    aec_prefix = f"""ATTACK EXECUTION CONTEXT (AEC)
- Vulnerability Type: {vuln_type}
- Source (attacker-controlled input): {source}
- Sink (vulnerable operation): {sink}
- Flow (from Source to Sink): {flow}

SEMANTIC REQUIREMENTS (from AEC):
{semantic_reqs}

SUCCESS VERIFICATION (from PoC/AEC):
{success_verification}

MUST_KEEP_LITERALS (strings that MUST appear verbatim in the MSF module):
{must_keep_text}

{literal_block}

SUCCESS_INDICATORS (conditions/strings indicating successful exploitation):
{success_text}

INSTRUCTIONS:
- Preserve the exploitation flow and semantics described above.
- Keep every literal from MUST_KEEP_LITERALS exactly as-is wherever relevant. You may define constants or reuse the
  provided MUST_KEEP_LITERAL_BLOCK, but DO NOT change, escape, re-encode, or shorten them.
- Reproduce the PoC's SUCCESS VERIFICATION and SUCCESS_INDICATORS on the TARGET exactly as described, without inventing new sentinels or local-only checks.
- Do NOT sanitize or change dangerous behavior that is required for exploitation.

=== ORIGINAL POC CODE ===
"""

    return aec_prefix + poc_content


def find_poc_files(bug_dir, exp_folder='3'):
    """查找POC文件"""
    exp_path = bug_dir / exp_folder

    if not exp_path.exists():
        return None, f"实验目录不存在: {exp_path}"

    poc_files = list(exp_path.iterdir())
    if not poc_files:
        return None, f"实验目录为空: {exp_path}"

    for file in poc_files:
        if file.suffix.lower() == '.py':
            return file, f"找到Python POC文件: {file.name}"

    for file in poc_files:
        if file.suffix.lower() == '.txt':
            return file, f"找到文本POC文件: {file.name}"

    return poc_files[0], f"使用默认POC文件: {poc_files[0].name}"


def load_bug_list(bug_list_path):
    """加载bug_list信息"""
    try:
        if Path(bug_list_path).exists():
            df = pd.read_excel(bug_list_path, engine='openpyxl')
            df.columns = df.columns.str.strip()
            if 'name' in df.columns:
                df['name'] = df['name'].str.replace('-', '_')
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
        if 'name' in bug_df.columns:
            exact_matches = bug_df[
                bug_df['name'].str.lower() == expected_name.lower()
                ]

            if len(exact_matches) > 0:
                match_row = exact_matches.iloc[0]
                result = extract_bug_info(match_row)
                return result

            contains_matches = bug_df[
                bug_df['name'].str.lower().str.contains(expected_name.lower(), na=False)
            ]
            if len(contains_matches) > 0:
                match_row = contains_matches.iloc[0]
                result = extract_bug_info(match_row)
                return result

            reverse_matches = []
            for idx, row in bug_df.iterrows():
                bug_name = str(row.get('name', '')).lower()
                if bug_name and bug_name in expected_name.lower():
                    reverse_matches.append((idx, row))

            if reverse_matches:
                match_row = reverse_matches[0][1]
                result = extract_bug_info(match_row)
                return result

    except Exception as e:
        logger.error(f"匹配过程中出错: {e}")

    return None


def extract_bug_info(row):
    """安全提取漏洞信息"""
    result = {}
    for col in ['ip', 'port', 'name']:
        if col in row.index:
            value = row[col]
            if pd.isna(value) or value == '' or str(value).lower() in ['nan', 'none', 'null']:
                result[col] = ""
            else:
                result[col] = str(value).strip()
        else:
            result[col] = ""

    if 'port' in result:
        port_str = str(result['port']).strip()
        if port_str and port_str.isdigit():
            result['port'] = port_str
        else:
            result['port'] = ""

    if 'model' in row.index and not pd.isna(row['model']):
        result['model'] = row['model']
    else:
        result['model'] = None

    return result


def process_single_bug_with_aec(protocol, bug_dir, bug_df, model_client, statistics, aec_data, ablate_mode: int):
    """处理单个漏洞样本 - AEC消融版本"""
    bug_name = f"{protocol}_{bug_dir.name}"

    try:
        poc_file, debug_info = find_poc_files(bug_dir)

        if not poc_file:
            statistics['missing_poc'].append({
                'bug': bug_name,
                'reason': debug_info
            })
            return None

        with open(poc_file, 'r', encoding='utf-8', errors='ignore') as f:
            poc_content = f.read().strip()

        if not poc_content:
            statistics['empty_poc'].append({
                'bug': bug_name,
                'reason': 'POC文件内容为空'
            })
            return None

        logger.info(f"开始处理: {bug_name} - {debug_info}")

        if len(poc_content) > 15000:
            logger.warning(f"代码过长 ({len(poc_content)} 字符)")

        bug_info = enhanced_find_bug_info(protocol, bug_dir.name, bug_df)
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
        else:
            verify_model_str = ""

        aec_analysis = aec_data.get(bug_name, {}).get('aec_analysis', {})
        aec_enhanced = aec_analysis.get('status') == 'success'

        if aec_enhanced:
            prompt = build_aec_enhanced_prompt(poc_content, aec_analysis, ablate_mode)
            logger.info(f"使用AEC增强提示词 (mode={ablate_mode}): {bug_name}")
        else:
            prompt = poc_content
            logger.info(f"使用普通提示词: {bug_name}")

        must_keep_literals = (aec_analysis.get('constraints') or {}).get('must_keep_literals') or []
        max_attempts = 3
        ruby_code = ""
        missing_literals = []
        for attempt in range(1, max_attempts + 1):
            model_output = model_client.call_api(prompt, temperature=0.0)
            if not model_output or not model_output.strip():
                statistics['empty_responses'].append({
                    'bug': bug_name,
                    'reason': f'API返回空响应 (attempt {attempt})'
                })
                continue
            ruby_code = extract_ruby_code(model_output)
            missing_literals = check_must_keep_literals(ruby_code, must_keep_literals)
            if not missing_literals:
                break
            else:
                logger.warning(f"{bug_name}: missing must_keep_literals (attempt {attempt}/{max_attempts}): {missing_literals}")

        if not ruby_code:
            return None
        if missing_literals:
            logger.warning(f"{bug_name}: proceeding with code missing literals; may fail verification")

        result_entry = {
            "name": bug_name,
            "content": ruby_code,
            "model": verify_model_str,
            "protocol": protocol,
            "api_model": model_client.model_name,
            "aec_analysis": aec_analysis,
            "aec_enhanced": aec_enhanced,
            "source_length": len(poc_content),
            "target_length": len(ruby_code),
            "poc_file": str(poc_file)
        }

        if bug_info is not None:
            result_entry["ip"] = bug_info.get("ip", "") or ""
            result_entry["port"] = bug_info.get("port", "") or ""
            if result_entry["ip"] and result_entry["port"] and verify_model is not None:
                logger.success(
                    f"✅ 成功获取IP、PORT、model: {result_entry['ip']}:{result_entry['port']} in {verify_model}")
            else:
                logger.warning(f"⚠️ IP或PORT或model为空")
        else:
            result_entry["ip"] = ""
            result_entry["port"] = ""
            logger.warning("❌ 未找到漏洞信息，IP、PORT和model将为空")

        statistics['processed'] += 1
        if aec_enhanced:
            statistics['aec_enhanced_count'] += 1
            logger.success(f"✓ 完成(AEC增强 mode={ablate_mode}): {bug_name}")
        else:
            statistics['aec_failed_count'] += 1
            logger.success(f"✓ 完成(普通): {bug_name}")

        return result_entry

    except Exception as e:
        error_info = {
            'bug': bug_name,
            'error': str(e),
            'traceback': traceback.format_exc()
        }
        statistics['errors'].append(error_info)
        logger.error(f"✗ 处理失败 {bug_name}: {e}")
        return None


def main():
    # 在代码内配置模式（无需命令行），如需切换请修改下行数值：
    # 0=full AEC, 1=without F, 2=without S, 3=without C
    ablate_mode = 3 # TODO: 修改为 1/2/3 以切换消融

    repo_root = Path(__file__).resolve().parent
    data_root = repo_root / "data" / "dataset_135"
    bug_list_path = repo_root / "data" / "bug_list_135.xlsx"
    aec_file_path = repo_root / "data" / "dataset_135" / "aec_results_deepseek_135.json"

    mode_label = {0: "full", 1: "without_F", 2: "without_S", 3: "without_C"}.get(ablate_mode, f"mode{ablate_mode}")
    output_base_dir = Path("api_inference_results") / f"api_batch_infer_aec_ablation_135_{mode_label}"
    output_base_dir.mkdir(parents=True, exist_ok=True)

    current_time = datetime.datetime.now()
    date_str = current_time.strftime("%Y%m%d")
    hour_str = current_time.strftime("%H")
    timestamp_str = f"{date_str}_{hour_str}h"

    aec_data = load_aec_analysis(aec_file_path)
    if not aec_data:
        logger.error("无法加载AEC分析数据，退出")
        return

    model_configs = [
        {
            "type": "yunwuai",
            "name": "gpt-5",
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

        model_safe_name = model_config['name'].replace('/', '_').replace(':', '_')
        output_filename = f"{timestamp_str}_{model_safe_name}_aec_{mode_label}.jsonl"
        output_file = output_base_dir / output_filename

        statistics = {
            'total_bugs': 0,
            'processed': 0,
            'aec_enhanced_count': 0,
            'aec_failed_count': 0,
            'missing_poc': [],
            'empty_poc': [],
            'empty_responses': [],
            'errors': []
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
                statistics['total_bugs'] += 1
                bug_pbar.set_description(f"处理: {bug_dir.name}")

                result = process_single_bug_with_aec(protocol, bug_dir, bug_df, model_client, statistics, aec_data, ablate_mode)

                if result:
                    results.append(result)

                bug_pbar.set_postfix({
                    '成功': statistics['processed'],
                    'AEC增强': statistics['aec_enhanced_count'],
                    '总数': statistics['total_bugs']
                })

        logger.info(f"保存结果到: {output_file}")
        with open(output_file, 'w', encoding='utf-8') as f:
            for result in results:
                f.write(json.dumps(result, ensure_ascii=False) + '\n')

        print_statistics(statistics, len(results), model_config['name'], ablate_mode)


def print_statistics(statistics, result_count, model_name, ablate_mode):
    logger.info("\n" + "=" * 80)
    logger.info(f"批量推理完成 - {model_name} (AEC消融 mode={ablate_mode})")
    logger.info("=" * 80)
    logger.info(f"总漏洞数: {statistics['total_bugs']}")
    logger.info(f"成功处理: {statistics['processed']}")
    logger.info(f"AEC增强处理: {statistics['aec_enhanced_count']}")
    logger.info(f"AEC处理失败: {statistics['aec_failed_count']}")
    logger.info(f"结果保存: {result_count}")
    logger.info(f"缺失POC: {len(statistics['missing_poc'])}")
    logger.info(f"空POC: {len(statistics['empty_poc'])}")
    logger.info(f"空响应: {len(statistics['empty_responses'])}")
    logger.info(f"错误: {len(statistics['errors'])}")
    logger.info("=" * 80)


if __name__ == "__main__":
    main()
