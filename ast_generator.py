# file: ast_generator.py
# !/usr/bin/env python3
"""
Extract a textual AST outline and structured AST (nodes/edges) from the dataset_135 PoCs.
The flow mirrors aec_generator.py: iterate PoCs, call the LLM once per sample,
parse the structured response, and save to JSON (ast_results_deepseek_135.json).

Differences vs AEC:
  - No per-vuln manual constraints.
  - Prompt asks for AST outline + machine-readable AST_JSON (nodes/edges), focusing on syntax structure.
"""
import json
import os
import time
import asyncio
import aiohttp
from pathlib import Path
from tqdm import tqdm
try:
    from loguru import logger
except ImportError:
    import logging
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logger = logging.getLogger("ast_generator")
import pandas as pd
from typing import Dict, List


class DeepSeekASTGenerator:
    def __init__(self, api_key: str, base_url: str = "https://api.deepseek.com/v1"):
        self.api_key = api_key
        self.base_url = base_url
        self.model = "deepseek-chat"
        self.max_retries = 3
        self.request_timeout = aiohttp.ClientTimeout(total=120)

        if hasattr(logger, "remove"):
            logger.remove()
            logger.add("ast_generation.log", rotation="10 MB", level="INFO")
            logger.add(lambda msg: tqdm.write(msg, end=""), colorize=True)

    async def analyze_single_poc(self, session: aiohttp.ClientSession,
                                 poc_content: str, bug_id: str) -> Dict:
        """Call LLM to extract AST outline + AST_JSON (nodes/edges) in one shot."""
        system_prompt = """You are a code analysis assistant. Read the PoC/EXP and output an abstract syntax tree (AST) outline plus a structured AST_JSON.

Focus on syntax/structure (functions, calls, literals, imports, control constructs), not vulnerability semantics.

CRITICAL: You MUST include the AST_JSON block exactly as specified. If you cannot infer nodes/edges, output an empty skeleton with nodes: [] and edges: [] (but still include the AST_JSON block).

**Output Format**
=== AST SUMMARY ===
- Language: [detected language]
- AST Outline: [tree-like textual outline of functions/blocks/calls/literals/imports; concise but structural]
- Key Literals: [string/byte literals as they appear in code]

=== AST_JSON ===
{
  "language": "...",
  "nodes": [
    {"id": "n1", "type": "Function", "name": "main", "params": ["..."]},
    {"id": "n2", "type": "Call", "name": "system", "value": "touch /tmp/success"},
    {"id": "n3", "type": "Literal", "value": "/tmp/success"}
  ],
  "edges": [
    {"from": "n1", "to": "n2", "type": "calls"},
    {"from": "n2", "to": "n3", "type": "arg"}
  ],
  "imports": ["..."],
  "literals": ["..."]
}
"""
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"请分析以下漏洞利用代码，输出 AST SUMMARY 与 AST_JSON：\n\n{poc_content}"}
            ],
            "temperature": 0.1,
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
                        parsed = self.parse_ast_response(content, bug_id)
                        # 如果 ast_json 为空，继续重试，最后一轮则返回空 skeleton
                        aj = parsed.get("ast_json") or {}
                        if aj.get("nodes") is None and aj.get("edges") is None:
                            aj_empty = {
                                "language": parsed.get("language", "unknown"),
                                "nodes": [],
                                "edges": [],
                                "imports": [],
                                "literals": []
                            }
                            parsed["ast_json"] = aj_empty
                        if parsed.get("ast_json", {}).get("nodes", []) or attempt == self.max_retries:
                            return parsed
                        else:
                            logger.warning(f"{bug_id} ast_json empty, retrying ({attempt}/{self.max_retries})")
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
        """Escape problematic characters for JSON parsing."""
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

    def parse_ast_response(self, response: str, bug_id: str) -> Dict:
        """Parse AST response into structured dict."""
        try:
            ast_data = {
                "language": "unknown",
                "ast_outline": "",
                "literals": "",
                "ast_json": {},
                "raw_response": response,
                "status": "success"
            }

            # 尝试多种分隔符，找出 JSON 部分
            json_part = ""
            text_part = response
            for marker in ["=== AST_JSON ===", "AST_JSON:", "AST_JSON"]:
                if marker in response:
                    parts = response.split(marker, 1)
                    text_part, json_part = parts[0], parts[1]
                    break

            lines = [line.strip() for line in text_part.split('\n') if line.strip()]
            lines = [
                line for line in lines
                if not (line.startswith('=== AST SUMMARY ===') or line.startswith('=== AST SUMMARY'))
            ]

            field_patterns = {
                "language": ["Language"],
                "literals": ["Key Literals", "Literals"],
                "ast_outline": ["AST Outline", "AST outline", "AST OUTLINE"]
            }

            current_field = None
            field_content: List[str] = []
            for line in lines:
                field_found = False
                for field_key, patterns in field_patterns.items():
                    for pattern in patterns:
                        if (line.startswith(f"- {pattern}:") or line.startswith(f"- {pattern}：") or
                                line.startswith(f"{pattern}:") or line.startswith(f"{pattern}：")):
                            if current_field and field_content:
                                ast_data[current_field] = '\n'.join(field_content).strip()
                            current_field = field_key
                            field_content = []
                            content_start = line.find('：') + 1 if '：' in line else line.find(':') + 1
                            if content_start > 0:
                                content = line[content_start:].strip()
                                if content:
                                    field_content.append(content)
                            field_found = True
                            break
                    if field_found:
                        break
                if not field_found and current_field:
                    field_content.append(line)

            if current_field and field_content:
                ast_data[current_field] = '\n'.join(field_content).strip()

            parsed_json = {}
            if json_part.strip():
                json_block = self._extract_json_block(json_part)
                if json_block:
                    try:
                        sanitized = self._sanitize_json_string(json_block)
                        parsed_json = json.loads(sanitized)
                    except Exception as je:
                        logger.warning(f"{bug_id} 解析 AST_JSON 失败: {je}")
                else:
                    logger.warning(f"{bug_id} 未找到 AST_JSON 块")

            # 如果解析不到，给一个空 skeleton，标记 needs_review 但不中断
            if not parsed_json:
                parsed_json = {
                    "language": ast_data.get("language", "unknown"),
                    "nodes": [],
                    "edges": [],
                    "imports": [],
                    "literals": []
                }
            ast_data["ast_json"] = parsed_json

            unknown_count = sum(
                1 for field in ["language", "ast_outline"]
                if ast_data[field] == "unknown" or not ast_data[field]
            )
            # 如果 language/outline 缺失，标记 needs_review；否则视作 success（即使 nodes/edges 为空）
            if unknown_count >= 2:
                ast_data["status"] = "needs_review"
                logger.warning(f"{bug_id} AST 解析不完整: {unknown_count} 个关键字段缺失")

            return ast_data

        except Exception as e:
            return self.create_error_result(bug_id, f"解析异常: {str(e)}")

    @staticmethod
    def create_error_result(bug_id: str, message: str) -> Dict:
        return {
            "status": "error",
            "error": message,
            "raw_response": "",
            "bug_id": bug_id
        }

    def load_dataset(self, dataset_root: Path) -> List[Dict]:
        """Load all PoCs under dataset_root (same traversal as aec_generator)."""
        bugs = []
        for protocol_dir in dataset_root.iterdir():
            if not protocol_dir.is_dir():
                continue
            for bug_dir in protocol_dir.iterdir():
                if not bug_dir.is_dir():
                    continue
                exp_dir = bug_dir / "3"
                if not exp_dir.exists():
                    continue
                poc_files = list(exp_dir.iterdir())
                if not poc_files:
                    continue
                poc_file = poc_files[0]
                try:
                    poc_content = poc_file.read_text(encoding='utf-8', errors='ignore')
                except Exception:
                    poc_content = poc_file.read_text(errors='ignore')
                bug_key = f"{protocol_dir.name}_{bug_dir.name}"
                bugs.append({
                    "key": bug_key,
                    "protocol": protocol_dir.name,
                    "bug": bug_dir.name,
                    "poc_content": poc_content,
                    "poc_file": str(poc_file),
                    "debug_info": f"{protocol_dir.name}/{bug_dir.name}/{poc_file.name}"
                })
        return bugs

    async def process_dataset(self, dataset_root: Path, output_file: Path):
        bugs = self.load_dataset(dataset_root)
        logger.info(f"开始扫描数据集... 共 {len(bugs)} 个样本")

        results = {}
        semaphore = asyncio.Semaphore(5)

        async with aiohttp.ClientSession() as session:
            tasks = [
                self.process_single_bug(session, semaphore, bug_info, results)
                for bug_info in bugs
            ]
            for f in tqdm(asyncio.as_completed(tasks), total=len(tasks), desc="处理漏洞样本"):
                await f

        self.save_results(results, output_file)

    async def process_single_bug(self, session: aiohttp.ClientSession,
                                 semaphore: asyncio.Semaphore, bug_info: Dict,
                                 results: Dict):
        async with semaphore:
            try:
                bug_key = bug_info['key']
                ast_analysis = await self.analyze_single_poc(
                    session, bug_info['poc_content'], bug_key
                )
                results[bug_key] = {
                    "protocol": bug_info['protocol'],
                    "bug": bug_info['bug'],
                    "poc_file": bug_info['poc_file'],
                    "ast_analysis": ast_analysis,
                    "timestamp": time.time(),
                    "debug_info": bug_info['debug_info']
                }

                if ast_analysis.get('status') == 'success':
                    logger.success(f"✓ 完成: {bug_key}")
                else:
                    logger.error(f"✗ 失败: {bug_key}")

                await asyncio.sleep(1)

            except Exception as e:
                logger.error(f"处理异常 {bug_info['key']}: {str(e)}")
                results[bug_info['key']] = {
                    "protocol": bug_info['protocol'],
                    "bug": bug_info['bug'],
                    "poc_file": bug_info['poc_file'],
                    "ast_analysis": self.create_error_result(bug_info['key'], str(e)),
                    "timestamp": time.time(),
                    "debug_info": bug_info['debug_info']
                }

    def save_results(self, results: Dict, output_file: Path):
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

        success_count = sum(1 for r in results.values()
                            if r['ast_analysis'].get('status') == 'success')

        logger.info("AST分析完成!")
        logger.info(f"总样本数: {len(results)}")
        logger.info(f"成功分析: {success_count}")
        logger.info(f"分析失败: {len(results) - success_count}")
        logger.info(f"结果保存至: {output_file}")


def main():
    repo_root = Path(__file__).resolve().parent
    deepseek_api_key = os.getenv("DEEPSEEK_API_KEY", "")
    dataset_root = repo_root / "data" / "dataset_135"
    output_file = repo_root / "data" / "dataset_135" / "ast_results_deepseek_135.json"

    if not deepseek_api_key:
        raise RuntimeError("Please set DEEPSEEK_API_KEY in the environment.")

    generator = DeepSeekASTGenerator(api_key=deepseek_api_key)
    asyncio.run(generator.process_dataset(dataset_root, output_file))


if __name__ == "__main__":
    main()
