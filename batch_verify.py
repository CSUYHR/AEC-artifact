#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import time
import sys
import io
import contextlib
from datetime import datetime
from verify import Ruby, Verify
import os
from pathlib import Path


class LogCapture:
    """捕获print输出的类"""

    def __init__(self):
        self.logs = []
        self.original_stdout = sys.stdout

    def write(self, text):
        # 同时写入原始stdout和保存到logs
        self.original_stdout.write(text)
        self.logs.append(text)

    def flush(self):
        self.original_stdout.flush()

    def get_logs_as_string(self):
        return ''.join(self.logs)

    def clear_logs(self):
        self.logs = []


def batch_verify_from_jsonl_with_logs(jsonl_file_path, output_txt_path, log_output_path=None, mode=1):
    """
    从JSONL文件批量验证Ruby代码，同时保存详细的运行日志

    Args:
        jsonl_file_path: 输入的JSONL文件路径
        output_txt_path: 输出结果的TXT文件路径
        log_output_path: 详细日志输出路径（如果为None则自动生成）
        mode: 验证模式（1为完整验证包括vulhub）
    """
    print(f"开始处理文件: {jsonl_file_path}")

    if not os.path.exists(jsonl_file_path):
        print(f"错误：文件不存在 {jsonl_file_path}")
        return

    # 自动生成日志文件路径
    if log_output_path is None:
        log_output_path = jsonl_file_path.replace('.jsonl', '_detailed_logs.txt')

    results = []
    total_count = 0
    success_count = 0
    error_count = 0

    # 统计各等级数量
    level_stats = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0, 5: 0}

    # 按等级分类存储样本名称
    level_samples = {
        0: [], 1: [], 2: [], 3: [], 4: [], 5: []
    }

    # 创建日志捕获对象
    log_capture = LogCapture()

    # 准备详细日志文件
    os.makedirs(os.path.dirname(log_output_path), exist_ok=True)

    with open(jsonl_file_path, 'r', encoding='utf-8') as f, \
            open(log_output_path, 'w', encoding='utf-8') as log_file:

        # 写入日志文件头部
        log_file.write("=" * 80 + "\n")
        log_file.write(f"详细验证日志 - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        log_file.write(f"输入文件: {jsonl_file_path}\n")
        log_file.write("=" * 80 + "\n\n")
        log_file.flush()

        for line_num, line in enumerate(f, 1):
            try:
                # 解析JSONL格式
                data = json.loads(line.strip())

                if not data.get('content'):
                    skip_msg = f"跳过空内容: {data.get('name', 'unknown')}"
                    print(skip_msg)
                    log_file.write(f"[跳过] {skip_msg}\n\n")
                    log_file.flush()
                    continue

                total_count += 1
                current_item = data.get('name', 'unknown')

                # 写入当前处理项目的日志头部
                log_header = f"\n{'=' * 60}\n[{total_count}] 开始处理: {current_item}\n时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n{'=' * 60}\n"
                print(f"[{total_count}] 处理: {current_item}")
                log_file.write(log_header)
                log_file.flush()

                # 清空之前的日志
                log_capture.clear_logs()

                # 重定向stdout到日志捕获器
                original_stdout = sys.stdout
                sys.stdout = log_capture

                try:
                    # 创建Ruby对象
                    test_ruby = Ruby(
                        name=data['name'].replace("-", "_") + '.rb',
                        content=data['content'],
                        model=data.get('model', '0'),
                        ip=data.get('ip', '127.0.0.1'),
                        port=data.get('port', '8080')
                    )

                    # 验证模块
                    verify = Verify(test_ruby, mode=mode)

                    # 执行验证
                    verified_ruby = verify.verify_ruby()
                    results.append(verified_ruby)

                    # 统计等级
                    level_stats[verified_ruby.level] += 1
                    # 按等级存储样本名称
                    level_samples[verified_ruby.level].append(verified_ruby.name)
                    success_count += 1

                finally:
                    # 恢复stdout
                    sys.stdout = original_stdout

                # 获取捕获的日志并写入文件
                captured_logs = log_capture.get_logs_as_string()
                log_file.write("验证过程输出:\n")
                log_file.write("-" * 40 + "\n")
                log_file.write(captured_logs)
                log_file.write("-" * 40 + "\n")
                log_file.write(f"验证结果: {verified_ruby.name} -> Level {verified_ruby.level}\n")
                if verified_ruby.message:
                    log_file.write(f"详细消息: {verified_ruby.message}\n")
                log_file.write(f"处理完成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                log_file.write("=" * 60 + "\n\n")
                log_file.flush()

                print(f"验证结果: {verified_ruby.name} -> Level {verified_ruby.level}")

            except Exception as e:
                # 恢复stdout（如果异常发生）
                if sys.stdout != original_stdout:
                    sys.stdout = original_stdout

                error_msg = f"错误处理第{line_num}行: {e}"
                print(error_msg)
                log_file.write(f"\n[错误] {error_msg}\n")
                log_file.write(f"数据内容: {line.strip()[:200]}...\n")
                log_file.write("=" * 60 + "\n\n")
                log_file.flush()
                error_count += 1
                continue

    # 保存统计结果
    print(f"\n保存结果到: {output_txt_path}")
    os.makedirs(os.path.dirname(output_txt_path), exist_ok=True)

    with open(output_txt_path, 'w', encoding='utf-8') as f:
        # 写入统计信息
        f.write("=" * 50 + "\n")
        f.write("批量验证统计结果\n")
        f.write("=" * 50 + "\n")
        f.write(f"输入文件: {jsonl_file_path}\n")
        f.write(f"详细日志: {log_output_path}\n")
        f.write(f"处理时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"总数量: {total_count}\n")
        f.write(f"成功验证: {success_count}\n")
        f.write(f"验证失败: {error_count}\n")
        f.write("\n等级分布:\n")
        for level, count in level_stats.items():
            percentage = (count / success_count * 100) if success_count > 0 else 0
            f.write(f"Level {level}: {count} ({percentage:.1f}%)\n")

        # 新增：按等级分类显示样本名称
        f.write("\n" + "=" * 50 + "\n")
        f.write("按等级分类的样本列表\n")
        f.write("=" * 50 + "\n")

        for level in [5, 4, 3, 2, 1, 0]:
            samples = level_samples[level]
            if samples:
                f.write(f"\n=== Level {level} ({len(samples)}个样本) ===\n")
                for i, sample in enumerate(samples, 1):
                    f.write(f"{i:2d}. {sample}\n")
            else:
                f.write(f"\n=== Level {level} (0个样本) ===\n")
                f.write("无\n")

        f.write("\n" + "=" * 50 + "\n")
        f.write("详细结果（按处理顺序）:\n")
        f.write("=" * 50 + "\n")

        # 写入详细结果
        for result in results:
            f.write(f"{result.name}: Level {result.level}\n")
            if result.message:
                f.write(f"  消息: {result.message}\n")
            f.write("\n")

    # 打印统计信息
    print("\n" + "=" * 60)
    print("批量验证完成!")
    print(f"详细日志已保存到: {log_output_path}")
    print(f"总数量: {total_count}")
    print(f"成功验证: {success_count}")
    print(f"验证失败: {error_count}")
    print("\n等级分布:")
    for level, count in level_stats.items():
        percentage = (count / success_count * 100) if success_count > 0 else 0
        print(f"Level {level}: {count} ({percentage:.1f}%)")

    # 在控制台也显示按等级分类的结果
    print("\n按等级分类的样本:")
    for level in [5, 4, 3, 2, 1, 0]:
        samples = level_samples[level]
        if samples:
            print(f"\nLevel {level} ({len(samples)}个):")
            for sample in samples:
                print(f"  - {sample}")

    print("=" * 60)

    return results, level_stats, level_samples


def batch_verify_multiple_models_with_logs(mode=1):
    """批量验证多个模型的结果，保存详细日志

    Args:
        mode: 验证模式，0=仅Level4，1=完整Level5验证
    """
    # 定义要处理的模型文件
    model_files = [
        "example.jsonl",
    ]
    base_path = os.getenv(
        "AEC_BATCH_VERIFY_BASE_PATH",
        str(Path(__file__).resolve().parent / "api_inference_results" / "api_batch_infer_aec_ablation_135_without_C"),
    )

    for model_file in model_files:
        jsonl_path = os.path.join(base_path, model_file)

        if not os.path.exists(jsonl_path):
            print(f"跳过不存在的文件: {jsonl_path}")
            continue

        # 生成输出文件名
        output_file = model_file.replace('.jsonl', '_verified.txt')
        log_file = model_file.replace('.jsonl', '_detailed_logs.txt')
        output_path = os.path.join(base_path, output_file)
        log_path = os.path.join(base_path, log_file)

        print(f"\n{'=' * 80}")
        print(f"开始处理模型: {model_file}")
        print(f"验证模式: mode={mode}")
        print(f"结果文件: {output_file}")
        print(f"日志文件: {log_file}")
        print(f"{'=' * 80}")

        # 执行批量验证
        try:
            results, stats, level_samples = batch_verify_from_jsonl_with_logs(
                jsonl_path, output_path, log_path, mode=mode
            )
            print(f"模型 {model_file} 处理完成")
            print(f"结果保存到: {output_path}")
            print(f"详细日志保存到: {log_path}")
        except Exception as e:
            print(f"处理模型 {model_file} 时出错: {e}")


if __name__ == '__main__':
    import sys

    if len(sys.argv) > 1:
        # 单文件模式
        jsonl_file = sys.argv[1]
        output_file = sys.argv[2] if len(sys.argv) > 2 else jsonl_file.replace('.jsonl', '_verified.txt')
        log_file = sys.argv[3] if len(sys.argv) > 3 else jsonl_file.replace('.jsonl', '_detailed_logs.txt')

        print(f"单文件验证模式")
        print(f"输入文件: {jsonl_file}")
        print(f"输出文件: {output_file}")
        print(f"日志文件: {log_file}")

        batch_verify_from_jsonl_with_logs(jsonl_file, output_file, log_file)
    else:
        # 批量模式
        print("批量验证模式 - 处理所有模型文件（包含详细日志）")
        batch_verify_multiple_models_with_logs()
