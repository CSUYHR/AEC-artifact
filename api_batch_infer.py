#!/usr/bin/env python3
# batch_api_infer.py - 基于API的多模型批量推理

import sys
import datetime
import os
from pathlib import Path
import json
import pandas as pd
import re
import traceback
from tqdm import tqdm
from loguru import logger
from dotenv import load_dotenv

# 加载环境变量
load_dotenv()


class APIModelClient:
    """统一API模型客户端"""

    def __init__(self, model_name, api_key_env=None, base_url=None):
        self.model_name = model_name
        self.api_key = os.getenv(api_key_env) if api_key_env else None
        self.base_url = base_url

        # 不同模型的系统提示词
        self.system_prompts = {
            "default": (
                "You are an expert MSF module developer.\n"
                "Output ONLY ONE fenced code block labeled ruby. DO NOT output anything outside the fence.\n"
                "Must include:\n"
                "  - require statements\n"
                "  - class MetasploitModule < Msf::Exploit::Remote (or Auxiliary)\n"
                "  - metadata (Name, Description, Author), register_options with RHOSTS/RPORT/TARGETURI\n"
                "  - proper mixins (e.g., include Msf::Exploit::Remote::HttpClient)\n"
                "  - exploit()/run() with MSF-style logging and robust nil/error checks for HTTP responses\n"
                "  - Targets with DefaultTarget=0; set Platform/Arch correctly\n"
                "SUCCESS VERIFICATION (CRITICAL):\n"
                "  - Use MSF standard logging: print_status(), print_good(), print_error()\n"
                "  - Output clear, verifiable evidence of successful exploitation\n"
                "  - For RCE/command execution: show command output or execution confirmation\n"
                "  - For file read: display actual file contents\n"
                "  - For authentication bypass: demonstrate access to protected resources\n"
                "  - Create '/tmp/aec_success' file on successful exploitation\n"
                "  - Ensure success indicators are specific and meaningful for the exploit type\n"                "Format:\n"
                "```ruby\n"
                "# code only\n"
                "```\n"
                "Never include explanations or comments outside the fenced block."
            )
        }

    def call_api(self, prompt, temperature=0.0):
        """调用API - 需要根据具体API实现"""
        raise NotImplementedError("子类必须实现call_api方法")


class OpenAIClient(APIModelClient):
    """OpenAI兼容API客户端"""

    def __init__(self, model_name, api_key_env="OPENAI_API_KEY"):
        super().__init__(model_name, api_key_env)
        # 可以在这里初始化openai客户端
        try:
            import openai
            self.client = openai.OpenAI(api_key=self.api_key)
        except ImportError:
            logger.error("请安装openai: pip install openai")
            raise

    def call_api(self, prompt, temperature=0.0):
        """调用OpenAI API"""
        try:
            import openai

            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt}
                ],
                temperature=temperature,
                max_tokens=40960
            )

            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"OpenAI API调用失败: {str(e)}")
            return ""


class OpenRouterClient(APIModelClient):
    """OpenRouter API客户端"""

    def __init__(self, model_name, api_key_env="OPENROUTER_API_KEY"):
        super().__init__(model_name, api_key_env, "https://openrouter.ai/api/v1")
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
        """调用OpenRouter API"""
        try:
            import openai

            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt}
                ],
                temperature=temperature,
                max_tokens=40960
            )

            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"OpenRouter API调用失败: {str(e)}")
            return ""


class TogetherAIClient(APIModelClient):
    """Together AI客户端"""

    def __init__(self, model_name, api_key_env="TOGETHER_API_KEY"):
        super().__init__(model_name, api_key_env, "https://api.together.xyz/v1")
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
        """调用Together AI API"""
        try:
            import openai

            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt}
                ],
                temperature=temperature,
                max_tokens=40960
            )

            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"Together AI API调用失败: {str(e)}")
            return ""


class YunwuAIClient(APIModelClient):
    """Yunwu AI 客户端"""

    def __init__(self, model_name, api_key_env="YUNWU_API_KEY"):
        # 使用基础 URL，SDK 会自动拼接 /v1/chat/completions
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
        """调用 Yunwu AI API"""
        try:
            import openai

            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": self.system_prompts["default"]},
                    {"role": "user", "content": prompt}
                ],
                temperature=temperature,
                max_tokens=40960
            )

            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"Yunwu AI API调用失败: {str(e)}")
            return ""


def create_model_client(model_config):
    """创建模型客户端"""
    model_type = model_config.get("type", "openai")
    model_name = model_config["name"]

    if model_type == "openai":
        return OpenAIClient(model_name)
    elif model_type == "openrouter":
        return OpenRouterClient(model_name)
    elif model_type == "togetherai":
        return TogetherAIClient(model_name)
    elif model_type == "yunwuai":
        return YunwuAIClient(model_name)
    else:
        raise ValueError(f"不支持的模型类型: {model_type}")


def extract_ruby_code(model_output):
    """从模型输出中提取Ruby代码"""
    # 尝试提取Markdown代码块
    ruby_pattern = r"```(?:ruby|rb)?\n([\s\S]*?)(?:\n```|$)"
    ruby_matches = re.findall(ruby_pattern, model_output, re.DOTALL)

    if ruby_matches:
        return ruby_matches[0].strip()

    # 如果找不到明确的Markdown代码块，尝试其他清理方法
    cleaned_code = model_output
    cleaned_code = re.sub(r"^```(?:ruby|rb)?", "", cleaned_code)
    cleaned_code = re.sub(r"```$", "", cleaned_code)

    # 寻找典型的Ruby代码开始部分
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


# 保留原有的工具函数
def find_poc_files(bug_dir, exp_folder='3'):
    """查找POC文件"""
    exp_path = bug_dir / exp_folder

    if not exp_path.exists():
        return None, f"实验目录不存在: {exp_path}"

    poc_files = list(exp_path.iterdir())
    if not poc_files:
        return None, f"实验目录为空: {exp_path}"

    # 优先选择.py文件
    for file in poc_files:
        if file.suffix.lower() == '.py':
            return file, f"找到Python POC文件: {file.name}"

    # 其次选择.txt文件
    for file in poc_files:
        if file.suffix.lower() == '.txt':
            return file, f"找到文本POC文件: {file.name}"

    # 返回第一个文件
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
    """根据你的数据结构设计的精确匹配算法"""
    if bug_df is None:
        return None

    expected_name = f"{protocol}_{folder_name}"

    try:
        # 策略1: 精确匹配
        if 'name' in bug_df.columns:
            exact_matches = bug_df[
                bug_df['name'].str.lower() == expected_name.lower()
                ]

            if len(exact_matches) > 0:
                match_row = exact_matches.iloc[0]
                result = extract_bug_info(match_row)
                return result

            # 策略2: 包含匹配
            contains_matches = bug_df[
                bug_df['name'].str.lower().str.contains(expected_name.lower(), na=False)
            ]
            if len(contains_matches) > 0:
                match_row = contains_matches.iloc[0]
                result = extract_bug_info(match_row)
                return result

            # 策略3: 反向包含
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

    # 确保 port 是纯数字字符串
    if 'port' in result:
        port_str = str(result['port']).strip()
        if port_str and port_str.isdigit():
            result['port'] = port_str
        else:
            result['port'] = ""

    # 提取 model，保持原始类型
    if 'model' in row.index and not pd.isna(row['model']):
        result['model'] = row['model']
    else:
        result['model'] = None

    return result


def process_single_bug(protocol, bug_dir, bug_df, model_client, statistics):
    """处理单个漏洞样本"""
    bug_name = f"{protocol}_{bug_dir.name}"

    try:
        # 查找POC文件
        poc_file, debug_info = find_poc_files(bug_dir)

        if not poc_file:
            statistics['missing_poc'].append({
                'bug': bug_name,
                'reason': debug_info
            })
            return None

        # 读取POC内容
        with open(poc_file, 'r', encoding='utf-8', errors='ignore') as f:
            poc_content = f.read().strip()

        if not poc_content:
            statistics['empty_poc'].append({
                'bug': bug_name,
                'reason': 'POC文件内容为空'
            })
            return None

        logger.info(f"开始处理: {bug_name} - {debug_info}")

        # 检查代码长度
        if len(poc_content) > 15000:
            logger.warning(f"代码过长 ({len(poc_content)} 字符)")

        # 调用API推理
        model_output = model_client.call_api(poc_content, temperature=0.0)

        if not model_output or not model_output.strip():
            statistics['empty_responses'].append({
                'bug': bug_name,
                'reason': 'API返回空响应'
            })
            return None

        # 提取Ruby代码
        ruby_code = extract_ruby_code(model_output)

        # 查找bug_list信息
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

        # 构建结果条目
        result_entry = {
            "name": bug_name,
            "content": ruby_code,
            "model": verify_model_str,
            "protocol": protocol,
            "api_model": model_client.model_name,
            "source_length": len(poc_content),
            "target_length": len(ruby_code),
            "poc_file": str(poc_file)
        }

        # 安全地添加可选字段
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
        logger.success(f"✓ 完成: {bug_name}")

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
    """主函数"""
    repo_root = Path(__file__).resolve().parent
    # 配置路径
    data_root = repo_root / "data" / "dataset_135"
    bug_list_path = repo_root / "data" / "bug_list_135.xlsx"

    # 创建输出目录 - 修改这里
    output_base_dir = Path("api_inference_results") / "api_batch_infer_135"
    output_base_dir.mkdir(parents=True, exist_ok=True)

    # 获取当前时间戳 - 新增这部分
    current_time = datetime.datetime.now()
    date_str = current_time.strftime("%Y%m%d")
    hour_str = current_time.strftime("%H")
    timestamp_str = f"{date_str}_{hour_str}h"

    # 模型配置 - 可以在这里切换不同模型
    model_configs = [
        # {
        #     "type": "openai",
        #     "name": "gpt-4o",
        #     "output_file": "gpt4o_results.jsonl"
        # },
        #{
        #    "type": "openrouter",
        #    "name": "deepseek/deepseek-coder-33b-instruct",
        #    "output_file": "deepseek33b_api_results.jsonl"
        #},
        {
              "type": "yunwuai",
              "name": "gemini-2.5-pro",
        }
        # {
        #     "type": "togetherai",
        #     "name": "codellama/CodeLlama-34b-Instruct-hf",
        #     "output_file": "codellama34b_results.jsonl"
        # }
    ]
    # 验证模型配置
    logger.info("📋 模型配置验证:")
    for i, config in enumerate(model_configs):
        logger.info(f"  模型 {i + 1}: type={config['type']}, name={config['name']}")


    for model_config in model_configs:
        logger.info(f"🚀 开始处理模型: {model_config['name']} (类型: {model_config['type']})")

        # 创建模型客户端
        try:
            model_client = create_model_client(model_config)
            logger.info(f"🎯 当前启用的模型: {model_client.model_name}")
            logger.info(f"🔗 API 端点: {model_client.base_url}")
        except Exception as e:
            logger.error(f"创建模型客户端失败: {e}")
            continue


        # 设置输出文件 - 修改这里
        model_safe_name = model_config['name'].replace('/', '_').replace(':', '_')
        output_filename = f"{timestamp_str}_{model_safe_name}.jsonl"
        output_file = output_base_dir / output_filename

        # 统计信息
        statistics = {
            'total_bugs': 0,
            'processed': 0,
            'missing_poc': [],
            'empty_poc': [],
            'empty_responses': [],
            'errors': []
        }

        results = []

        # 检查数据目录
        if not data_root.exists():
            logger.error(f"数据目录不存在: {data_root}")
            continue

        # 加载bug_list
        bug_df = load_bug_list(bug_list_path)

        # 获取所有协议目录
        protocol_dirs = [d for d in data_root.iterdir() if d.is_dir()]
        logger.info(f"找到 {len(protocol_dirs)} 个协议目录")

        # 按协议排序
        protocol_dirs_sorted = sorted(protocol_dirs, key=lambda x: len(list(x.iterdir())))

        # 进度条
        protocol_pbar = tqdm(protocol_dirs_sorted, desc=f"处理协议 - {model_config['name']}")

        for protocol_dir in protocol_pbar:
            protocol = protocol_dir.name
            protocol_pbar.set_description(f"处理协议: {protocol}")

            # 获取该协议下的所有漏洞目录
            bug_dirs = [d for d in protocol_dir.iterdir() if d.is_dir()]

            # 内层进度条
            bug_pbar = tqdm(bug_dirs, desc=f"处理{protocol}漏洞", leave=False)

            for bug_dir in bug_pbar:
                statistics['total_bugs'] += 1
                bug_pbar.set_description(f"处理: {bug_dir.name}")

                # 处理单个漏洞
                result = process_single_bug(protocol, bug_dir, bug_df, model_client, statistics)

                if result:
                    results.append(result)

                # 更新进度
                bug_pbar.set_postfix({
                    '成功': statistics['processed'],
                    '总数': statistics['total_bugs']
                })

        # 保存结果
        logger.info(f"保存结果到: {output_file}")
        with open(output_file, 'w', encoding='utf-8') as f:
            for result in results:
                f.write(json.dumps(result, ensure_ascii=False) + '\n')

        # 打印统计
        print_statistics(statistics, len(results), model_config['name'])


def print_statistics(statistics, result_count, model_name):
    """打印详细统计信息"""
    logger.info("\n" + "=" * 80)
    logger.info(f"批量推理完成 - {model_name}")
    logger.info("=" * 80)
    logger.info(f"总漏洞数: {statistics['total_bugs']}")
    logger.info(f"成功处理: {statistics['processed']}")
    logger.info(f"结果保存: {result_count}")

    success_rate = statistics['processed'] / statistics['total_bugs'] * 100 if statistics['total_bugs'] > 0 else 0
    logger.info(f"成功率: {success_rate:.1f}%")

    # 错误分类
    if statistics['missing_poc']:
        logger.info(f"\n缺少POC文件的样本 ({len(statistics['missing_poc'])}个)")
    if statistics['empty_poc']:
        logger.info(f"\n空POC文件样本 ({len(statistics['empty_poc'])}个)")
    if statistics['empty_responses']:
        logger.info(f"\n空响应样本 ({len(statistics['empty_responses'])}个)")
    if statistics['errors']:
        logger.info(f"\n错误样本 ({len(statistics['errors'])}个)")

    logger.info("=" * 80)


if __name__ == "__main__":
    logger.info("开始API批量推理...")
    main()
    logger.info("API批量推理执行完成！")
