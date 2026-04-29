# file: aec_generator_deepseek.py
# !/usr/bin/env python3
import json
import os
import time
import asyncio
import aiohttp
from pathlib import Path
from tqdm import tqdm
from loguru import logger
import pandas as pd
from typing import Dict, List


class DeepSeekAECGenerator:
    MANUAL_CONSTRAINTS = {
        "http_ofbiz_cve_2020_9496": {
            "must_keep_literals": [
                "POST /webtools/control/xmlrpc HTTP/1.1",
                "Content-Type: application/xml",
                "<methodName>ProjectDiscovery</methodName>",
                "<serializable xmlns=\"http://ws.apache.org/xmlrpc/namespaces/extensions\">",
                "rO0ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1",
                "PriorityQueue",
                "TemplatesImpl",
                "call_user_func_array"
            ],
            "success_indicators": [
                "/tmp/success"
            ]
        },
        "http_ofbiz_cve_2023_49070": {
            "must_keep_literals": [
                "/webtools/control/xmlrpc",
                "<methodName>ProjectDiscovery</methodName>",
                "<serializable xmlns=\"http://ws.apache.org/xmlrpc/namespaces/extensions\">",
                "rO0ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1",
                "PriorityQueue",
                "TemplatesImpl"
            ],
            "success_indicators": [
                "/tmp/success"
            ]
        }
    }

    def __init__(self, api_key: str, base_url: str = "https://api.deepseek.com/v1"):
        self.api_key = api_key
        self.base_url = base_url
        self.model = "deepseek-chat"  # 可以根据需要调整模型
        self.max_retries = 3
        self.request_timeout = aiohttp.ClientTimeout(total=120)

        # 配置日志
        logger.remove()
        logger.add("aec_generation.log", rotation="10 MB", level="INFO")
        logger.add(lambda msg: tqdm.write(msg, end=""), colorize=True)

    async def analyze_single_poc(self, session: aiohttp.ClientSession,
                                 poc_content: str, bug_id: str) -> Dict:
        """分析单个POC文件"""
        system_prompt =  """You are a senior exploit analyst. Read the given PoC/EXP and extract an accurate Attack Execution Context (AEC).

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
                {"role": "user", "content": f"请分析以下漏洞利用代码：\n\n{poc_content}"}
            ],
            "temperature": 0.1,  # 低温度保证输出稳定性
            "max_tokens": 2000
        }

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }

        for attempt in range(1, self.max_retries + 1):
            try:
                async with session.post(
                        f"{self.base_url}/chat/completions",
                        json=payload,
                        headers=headers,
                        timeout=self.request_timeout
                ) as response:

                    if response.status == 200:
                        result = await response.json()
                        content = result["choices"][0]["message"]["content"]
                        return self.parse_aec_response(content, bug_id)
                    else:
                        error_text = await response.text()
                        logger.warning(
                            f"API调用失败 {bug_id} (attempt {attempt}/{self.max_retries}): "
                            f"{response.status} - {error_text}"
                        )
                        if attempt == self.max_retries:
                            return self.create_error_result(bug_id, f"API错误: {response.status}")

            except asyncio.TimeoutError:
                logger.warning(f"API调用超时 {bug_id} (attempt {attempt}/{self.max_retries})")
                if attempt == self.max_retries:
                    return self.create_error_result(bug_id, "API调用超时")
            except Exception as e:
                logger.warning(f"分析失败 {bug_id} (attempt {attempt}/{self.max_retries}): {str(e)}")
                if attempt == self.max_retries:
                    return self.create_error_result(bug_id, f"异常: {str(e)}")

            await asyncio.sleep(2 * attempt)

    @staticmethod
    def _sanitize_json_string(content: str) -> str:
        """对JSON字符串进行转义，避免非法字符导致解析失败"""
        result = []
        i = 0
        length = len(content)
        hex_digits = "0123456789abcdefABCDEF"
        in_string = False

        while i < length:
            ch = content[i]
            if not in_string:
                result.append(ch)
                if ch == '"':
                    in_string = True
                i += 1
                continue

            # in string literal
            if ch == '"':
                result.append(ch)
                in_string = False
                i += 1
                continue

            if ch == '\\':
                if i + 1 < length:
                    nxt = content[i + 1]
                    if nxt in '"\\/bfnrtu':
                        result.append('\\' + nxt)
                        i += 2
                        continue
                    if nxt == 'x' and i + 3 < length and content[i+2] in hex_digits and content[i+3] in hex_digits:
                        hex_part = content[i+2:i+4]
                        result.append(f'\\u00{hex_part}')
                        i += 4
                        continue
                result.append('\\\\')
                i += 1
                continue

            if ch == '\r':
                result.append('\\r')
            elif ch == '\n':
                result.append('\\n')
            elif ch == '\t':
                result.append('\\t')
            elif ord(ch) < 0x20:
                result.append(f'\\u{ord(ch):04x}')
            else:
                result.append(ch)
            i += 1

        return ''.join(result)

    @staticmethod
    def _extract_json_block(text: str) -> str:
        start = text.find('{')
        if start == -1:
            return ""
        depth = 0
        in_string = False
        escape = False
        for idx in range(start, len(text)):
            ch = text[idx]
            if escape:
                escape = False
                continue
            if ch == '\\':
                escape = True
                continue
            if ch == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    return text[start:idx + 1]
        return ""

    def parse_aec_response(self, response: str, bug_id: str) -> Dict:
        """完全重写的AEC响应解析器"""
        try:
            aec_data = {
                "vulnerability_type": "未知",
                "source": "未知",
                "sink": "未知",
                "flow": "未知",
                "semantic_requirements": "未知",
                "success_verification": "未知",
                "constraints": {},
                "raw_response": response,
                "status": "success"
            }

            marker = "=== CONSTRAINTS_JSON ==="
            if marker in response:
                text_part, json_part = response.split(marker, 1)
            else:
                text_part, json_part = response, ""

            # 移除标题行
            lines = [line.strip() for line in text_part.split('\n') if line.strip()]
            lines = [
                line for line in lines
                if not (line.startswith('=== AEC分析 ===') or line.startswith('=== AEC ANALYSIS ==='))
            ]

            current_field = None
            field_content = []

            # 字段映射
            field_patterns = {
                "vulnerability_type": ["漏洞类型", "Vulnerability Type"],
                "source": ["Source（源）", "source（源）", "Source"],
                "sink": ["Sink（汇）", "sink（汇）", "Sink"],
                "flow": ["Flow（流）", "flow（流）", "Flow"],
                "semantic_requirements": ["语义保留要求", "Semantic Requirements"],
                "success_verification": ["成功验证方式", "成功验证方法", "Success Verification"]
            }

            for line in lines:
                # 检查是否是新的字段开始
                field_found = False
                for field_key, patterns in field_patterns.items():
                    for pattern in patterns:
                        # 匹配格式：- 字段名： 或 **字段名**： 等
                        if (line.startswith(f"- {pattern}：") or
                                line.startswith(f"- **{pattern}**：") or
                                line.startswith(f"**{pattern}**：") or
                                line.startswith(f"- {pattern}:") or
                                line.startswith(f"- **{pattern}**:")):

                            # 保存上一个字段的内容
                            if current_field and field_content:
                                aec_data[current_field] = '\n'.join(field_content).strip()

                            # 开始新字段
                            current_field = field_key
                            field_content = []

                            # 提取当前行的内容（去掉字段标记后的部分）
                            content_start = line.find('：') + 1 if '：' in line else line.find(':') + 1
                            if content_start > 0:
                                content = line[content_start:].strip()
                                if content:
                                    field_content.append(content)

                            field_found = True
                            break
                    if field_found:
                        break

                # 如果不是新字段，且当前有活跃字段，则作为内容续行
                if not field_found and current_field:
                    # 检查是否是列表项或缩进内容（属于当前字段）
                    is_continuation = (
                            line.startswith(('1.', '2.', '3.', '4.', '5.', '6.', '7.', '8.', '9.', '0.')) or  # 数字列表
                            line.startswith('- ') or  # 普通列表
                            line.startswith('  ') or  # 缩进内容
                            line.startswith('* ') or  # 星号列表
                            (line and not any(
                                pattern in line for patterns in field_patterns.values() for pattern in patterns))
                    # 不包含其他字段名
                    )

                    if is_continuation:
                        field_content.append(line)
                    else:
                        # 遇到新字段但没有正确识别，可能是格式异常
                        pass

            # 保存最后一个字段的内容
            if current_field and field_content:
                aec_data[current_field] = '\n'.join(field_content).strip()

            # 解析机器可读约束
            constraints = {}
            if json_part.strip():
                json_block = self._extract_json_block(json_part)
                if json_block:
                    try:
                        sanitized = self._sanitize_json_string(json_block)
                        constraints = json.loads(sanitized)
                    except Exception as je:
                        manual = self.MANUAL_CONSTRAINTS.get(bug_id)
                        if manual:
                            logger.warning(f"{bug_id} 使用手动约束 (解析失败: {je})")
                            constraints = manual
                        else:
                            logger.warning(f"解析约束 JSON 失败 {bug_id}: {je}")
                else:
                    manual = self.MANUAL_CONSTRAINTS.get(bug_id)
                    if manual:
                        logger.warning(f"{bug_id} 使用手动约束")
                        constraints = manual
                    else:
                        logger.warning(f"解析约束 JSON 失败 {bug_id}: 未找到完整的JSON结构")
            aec_data["constraints"] = constraints

            # 验证结果
            unknown_count = sum(
                1
                for field in [
                    'vulnerability_type',
                    'source',
                    'sink',
                    'flow',
                    'semantic_requirements',
                    'success_verification'
                ]
                if aec_data[field] == "未知")

            if unknown_count >= 3:
                aec_data["status"] = "needs_review"
                logger.warning(f"解析不完整 {bug_id}: {unknown_count}个字段缺失")
            elif unknown_count > 0:
                logger.info(f"部分字段缺失 {bug_id}: {unknown_count}个字段缺失")

            return aec_data

        except Exception as e:
            logger.error(f"解析响应失败 {bug_id}: {str(e)}")
            return self.create_error_result(bug_id, f"解析失败: {str(e)}")

    def create_error_result(self, bug_id: str, error_msg: str) -> Dict:
        """创建错误结果"""
        return {
            "vulnerability_type": "分析失败",
            "source": error_msg,
            "sink": error_msg,
            "flow": error_msg,
            "semantic_requirements": error_msg,
            "success_verification": error_msg,
            "constraints": {},
            "raw_response": "",
            "status": "error"
        }

    def find_poc_files(self, bug_dir: Path) -> tuple:
        """查找POC文件"""
        # 检查常见的POC文件位置和命名
        possible_locations = [
            bug_dir / "3" / "poc.py",
            bug_dir / "3" / "poc.txt",
            bug_dir / "3" / "exp.py",
            bug_dir / "3" / "exploit.py",
            bug_dir / "poc.py",
            bug_dir / "poc.txt"
        ]

        for poc_path in possible_locations:
            if poc_path.exists() and poc_path.is_file():
                return poc_path, f"找到POC: {poc_path.name}"

        # 尝试在3目录下查找任何文件
        exp_dir = bug_dir / "3"
        if exp_dir.exists() and exp_dir.is_dir():
            for file in exp_dir.iterdir():
                if file.is_file() and file.suffix in ['.py', '.txt', '.c', '.java']:
                    return file, f"找到POC: {file.name}"

        return None, "未找到POC文件"

    async def process_dataset(self, dataset_root: Path, output_file: Path,
                              max_concurrent: int = 5) -> Dict:
        """处理整个数据集"""
        results = {}
        semaphore = asyncio.Semaphore(max_concurrent)

        # 收集所有需要处理的样本
        tasks = []
        bug_info_list = []

        logger.info("开始扫描数据集...")
        for protocol_dir in dataset_root.iterdir():
            if not protocol_dir.is_dir():
                continue

            for bug_dir in protocol_dir.iterdir():
                if not bug_dir.is_dir():
                    continue

                # 查找POC文件
                poc_file, debug_info = self.find_poc_files(bug_dir)
                if not poc_file:
                    logger.warning(f"跳过 {protocol_dir.name}/{bug_dir.name}: {debug_info}")
                    continue

                # 读取POC内容
                try:
                    with open(poc_file, 'r', encoding='utf-8', errors='ignore') as f:
                        poc_content = f.read().strip()

                    if not poc_content:
                        logger.warning(f"跳过 {protocol_dir.name}/{bug_dir.name}: POC文件为空")
                        continue

                    bug_key = f"{protocol_dir.name}_{bug_dir.name}"
                    bug_info_list.append({
                        'key': bug_key,
                        'protocol': protocol_dir.name,
                        'bug': bug_dir.name,
                        'poc_content': poc_content,
                        'poc_file': str(poc_file),
                        'debug_info': debug_info
                    })

                except Exception as e:
                    logger.error(f"读取POC失败 {protocol_dir.name}/{bug_dir.name}: {str(e)}")

        logger.info(f"找到 {len(bug_info_list)} 个有效POC样本")

        # 创建异步任务
        async with aiohttp.ClientSession() as session:
            for bug_info in bug_info_list:
                task = self.process_single_bug(session, semaphore, bug_info, results)
                tasks.append(task)

            # 使用tqdm显示进度
            for f in tqdm(asyncio.as_completed(tasks), total=len(tasks),
                          desc="生成AEC分析"):
                await f

        # 保存结果
        self.save_results(results, output_file)
        return results

    async def process_single_bug(self, session: aiohttp.ClientSession,
                                 semaphore: asyncio.Semaphore, bug_info: Dict,
                                 results: Dict):
        """处理单个bug样本"""
        async with semaphore:
            try:
                bug_key = bug_info['key']

                # 调用DeepSeek API分析
                aec_analysis = await self.analyze_single_poc(
                    session, bug_info['poc_content'], bug_key
                )

                # 存储结果
                results[bug_key] = {
                    "protocol": bug_info['protocol'],
                    "bug": bug_info['bug'],
                    "poc_file": bug_info['poc_file'],
                    "aec_analysis": aec_analysis,
                    "timestamp": time.time(),
                    "debug_info": bug_info['debug_info']
                }

                if aec_analysis.get('status') == 'success':
                    logger.success(f"✓ 完成: {bug_key}")
                else:
                    logger.error(f"✗ 失败: {bug_key}")

                # 添加延迟避免速率限制
                await asyncio.sleep(1)

            except Exception as e:
                logger.error(f"处理异常 {bug_info['key']}: {str(e)}")
                results[bug_info['key']] = {
                    "protocol": bug_info['protocol'],
                    "bug": bug_info['bug'],
                    "poc_file": bug_info['poc_file'],
                    "aec_analysis": self.create_error_result(bug_info['key'], str(e)),
                    "timestamp": time.time(),
                    "debug_info": bug_info['debug_info']
                }

    def save_results(self, results: Dict, output_file: Path):
        """保存结果到文件"""
        # 确保输出目录存在
        output_file.parent.mkdir(parents=True, exist_ok=True)

        # 保存完整结果
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

        # 生成统计信息
        success_count = sum(1 for r in results.values()
                            if r['aec_analysis'].get('status') == 'success')

        logger.info(f"AEC分析完成!")
        logger.info(f"总样本数: {len(results)}")
        logger.info(f"成功分析: {success_count}")
        logger.info(f"分析失败: {len(results) - success_count}")
        logger.info(f"结果保存至: {output_file}")


def main():
    """主函数"""
    repo_root = Path(__file__).resolve().parent
    deepseek_api_key = os.getenv("DEEPSEEK_API_KEY", "")
    dataset_root = repo_root / "data" / "dataset_135"
    output_file = repo_root / "data" / "dataset_135" / "aec_results_deepseek_135.json"

    if not deepseek_api_key:
        raise RuntimeError("Please set DEEPSEEK_API_KEY in the environment.")

    # 创建生成器实例
    generator = DeepSeekAECGenerator(api_key=deepseek_api_key)

    # 运行AEC生成
    asyncio.run(generator.process_dataset(dataset_root, output_file))


if __name__ == "__main__":
    main()
