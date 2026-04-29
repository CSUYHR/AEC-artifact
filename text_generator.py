#!/usr/bin/env python3
import asyncio
import json
import os
import time
from pathlib import Path
from typing import Dict

import aiohttp
from loguru import logger
from tqdm import tqdm


class DeepSeekTextGenerator:
    def __init__(self, api_key: str, base_url: str = "https://api.deepseek.com/v1"):
        self.api_key = api_key
        self.base_url = base_url
        self.model = "deepseek-chat"
        self.max_retries = 3
        self.request_timeout = aiohttp.ClientTimeout(total=120)

        logger.remove()
        logger.add("text_generation.log", rotation="10 MB", level="INFO")
        logger.add(lambda msg: tqdm.write(msg, end=""), colorize=True)

    async def analyze_single_poc(self, session: aiohttp.ClientSession, poc_content: str, bug_id: str) -> Dict:
        system_prompt = """You are producing a source-surface summary for a translation baseline.

Your summary must stay at the level of directly observable code behavior.

Write in English only.

Allowed content:
1. Observable operations in the code, such as requests, function calls, file reads/writes, socket actions, parsing, encoding, loops, and thread/process creation.
2. Explicit data objects, endpoints, headers, parameters, filenames, or protocol messages that appear in the code.
3. Coarse execution order that is visibly encoded in the source.
4. Neutral implementation facts directly supported by the PoC text.

Forbidden content:
1. Do NOT explain the attack goal, exploit intent, vulnerability type, trigger condition, sink behavior, or why the code may work.
2. Do NOT describe success conditions, verification logic, indicators, expected effects, or attack outcomes.
3. Do NOT identify any detail as critical, essential, required, immutable, preserved, or constrained.
4. Do NOT use AEC-style concepts or near-equivalents such as source, sink, flow, semantics, success verification, must_keep_literals, success_indicators, trigger path, exploit chain, or attack step.
5. Do NOT interpret a string, request, or code fragment in terms of what it achieves. Only describe that it is present and where it is used.
6. Do NOT add information that is not explicitly visible in the PoC.

Style requirements:
1. Use plain descriptive prose, not bullet points.
2. Keep the tone neutral and code-facing.
3. Prefer "the code sends", "the script opens", "the program reads", "the request includes" over interpretive phrases.
4. Keep the summary concise: 2-5 sentences.

Output format:
=== TEXT SUMMARY ===
[A concise English summary of only source-visible behavior.]
"""

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": (
                        "Summarize only the behavior directly visible in the following PoC source code. "
                        "Do not explain what the code is trying to achieve. Output English only.\n\n"
                        f"{poc_content}"
                    ),
                },
            ],
            "temperature": 0.1,
            "max_tokens": 800,
        }

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

        for attempt in range(1, self.max_retries + 1):
            try:
                async with session.post(
                    f"{self.base_url}/chat/completions",
                    json=payload,
                    headers=headers,
                    timeout=self.request_timeout,
                ) as response:
                    if response.status == 200:
                        result = await response.json()
                        content = result["choices"][0]["message"]["content"]
                        parsed = self.parse_text_response(content, bug_id)
                        if parsed.get("status") == "success" and self.summary_has_semantic_leakage(parsed.get("summary", "")):
                            logger.warning(
                                f"{bug_id} 文本摘要出现语义越界 (attempt {attempt}/{self.max_retries})"
                            )
                            if attempt == self.max_retries:
                                return parsed
                            await asyncio.sleep(2 * attempt)
                            continue
                        return parsed
                    error_text = await response.text()
                    logger.warning(
                        f"API调用失败 {bug_id} (attempt {attempt}/{self.max_retries}): "
                        f"{response.status} - {error_text}"
                    )
                    if attempt == self.max_retries:
                        return self.create_error_result(f"API错误: {response.status}")
            except asyncio.TimeoutError:
                logger.warning(f"API调用超时 {bug_id} (attempt {attempt}/{self.max_retries})")
                if attempt == self.max_retries:
                    return self.create_error_result("API调用超时")
            except Exception as e:
                logger.warning(f"分析失败 {bug_id} (attempt {attempt}/{self.max_retries}): {str(e)}")
                if attempt == self.max_retries:
                    return self.create_error_result(f"异常: {str(e)}")

            await asyncio.sleep(2 * attempt)

    @staticmethod
    def parse_text_response(response: str, bug_id: str) -> Dict:
        text = response.strip()
        marker = "=== TEXT SUMMARY ==="
        if marker in text:
            text = text.split(marker, 1)[1].strip()

        # Remove enclosing fences if the model adds them.
        if text.startswith("```"):
            lines = text.splitlines()
            if lines:
                lines = lines[1:]
            while lines and lines[-1].strip().startswith("```"):
                lines.pop()
            text = "\n".join(lines).strip()

        if not text:
            logger.warning(f"{bug_id} 文本摘要为空")
            return {
                "summary": "",
                "raw_response": response,
                "status": "error",
            }

        return {
            "summary": text,
            "raw_response": response,
            "status": "success",
        }

    @staticmethod
    def summary_has_semantic_leakage(summary: str) -> bool:
        lowered = summary.lower()
        leakage_patterns = [
            "vulnerability",
            "exploit",
            "attack goal",
            "exploit goal",
            "exploit intent",
            "success condition",
            "success indicator",
            "success verification",
            "verify",
            "verification",
            "trigger",
            "sink",
            "source",
            "semantic requirement",
            "must keep",
            "must preserve",
            "constraint",
            "critical detail",
            "critical semantic",
            "rce",
            "remote code execution",
            "sql injection",
            "command execution",
            "deserialization",
            "xxe",
        ]
        return any(pattern in lowered for pattern in leakage_patterns)

    @staticmethod
    def create_error_result(error_msg: str) -> Dict:
        return {
            "summary": error_msg,
            "raw_response": "",
            "status": "error",
        }

    @staticmethod
    def find_poc_files(bug_dir: Path):
        possible_locations = [
            bug_dir / "3" / "poc.py",
            bug_dir / "3" / "poc.txt",
            bug_dir / "3" / "exp.py",
            bug_dir / "3" / "exploit.py",
            bug_dir / "poc.py",
            bug_dir / "poc.txt",
        ]

        for poc_path in possible_locations:
            if poc_path.exists() and poc_path.is_file():
                return poc_path, f"找到POC: {poc_path.name}"

        exp_dir = bug_dir / "3"
        if exp_dir.exists() and exp_dir.is_dir():
            for file in exp_dir.iterdir():
                if file.is_file() and file.suffix in [".py", ".txt", ".c", ".java", ".js", ".php", ".sh"]:
                    return file, f"找到POC: {file.name}"

        return None, "未找到POC文件"

    async def process_dataset(self, dataset_root: Path, output_file: Path, max_concurrent: int = 5) -> Dict:
        results = {}
        semaphore = asyncio.Semaphore(max_concurrent)
        tasks = []
        bug_info_list = []

        logger.info("开始扫描数据集... 共 135 个样本")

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
                    poc_content = poc_file.read_text(encoding="utf-8", errors="ignore").strip()
                    if not poc_content:
                        logger.warning(f"跳过 {protocol_dir.name}/{bug_dir.name}: POC文件为空")
                        continue

                    bug_key = f"{protocol_dir.name}_{bug_dir.name}"
                    bug_info_list.append(
                        {
                            "key": bug_key,
                            "protocol": protocol_dir.name,
                            "bug": bug_dir.name,
                            "poc_content": poc_content,
                            "poc_file": str(poc_file),
                            "debug_info": debug_info,
                        }
                    )
                except Exception as e:
                    logger.error(f"读取POC失败 {protocol_dir.name}/{bug_dir.name}: {str(e)}")

        async with aiohttp.ClientSession() as session:
            for bug_info in bug_info_list:
                tasks.append(self.process_single_bug(session, semaphore, bug_info, results))

            for f in tqdm(asyncio.as_completed(tasks), total=len(tasks), desc="生成源码表层摘要"):
                await f

        self.save_results(results, output_file)
        return results

    async def process_single_bug(
        self,
        session: aiohttp.ClientSession,
        semaphore: asyncio.Semaphore,
        bug_info: Dict,
        results: Dict,
    ):
        async with semaphore:
            try:
                bug_key = bug_info["key"]
                text_analysis = await self.analyze_single_poc(session, bug_info["poc_content"], bug_key)
                results[bug_key] = {
                    "protocol": bug_info["protocol"],
                    "bug": bug_info["bug"],
                    "poc_file": bug_info["poc_file"],
                    "text_analysis": text_analysis,
                    "timestamp": time.time(),
                    "debug_info": bug_info["debug_info"],
                }

                if text_analysis.get("status") == "success":
                    logger.success(f"✓ 完成: {bug_key}")
                else:
                    logger.error(f"✗ 失败: {bug_key}")

                await asyncio.sleep(1)
            except Exception as e:
                logger.error(f"处理异常 {bug_info['key']}: {str(e)}")
                results[bug_info["key"]] = {
                    "protocol": bug_info["protocol"],
                    "bug": bug_info["bug"],
                    "poc_file": bug_info["poc_file"],
                    "text_analysis": self.create_error_result(str(e)),
                    "timestamp": time.time(),
                    "debug_info": bug_info["debug_info"],
                }

    @staticmethod
    def save_results(results: Dict, output_file: Path):
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

        success_count = sum(1 for r in results.values() if r["text_analysis"].get("status") == "success")
        logger.info("Text分析完成!")
        logger.info(f"总样本数: {len(results)}")
        logger.info(f"成功分析: {success_count}")
        logger.info(f"分析失败: {len(results) - success_count}")
        logger.info(f"结果保存至: {output_file}")


def main():
    repo_root = Path(__file__).resolve().parent
    api_key = os.getenv("DEEPSEEK_API_KEY", "")
    dataset_root = repo_root / "data" / "dataset_135"
    output_file = repo_root / "data" / "dataset_135" / "text_results_deepseek_135.json"

    if not api_key:
        raise RuntimeError("Please set DEEPSEEK_API_KEY in the environment.")

    generator = DeepSeekTextGenerator(api_key=api_key)
    asyncio.run(generator.process_dataset(dataset_root, output_file))


if __name__ == "__main__":
    main()
