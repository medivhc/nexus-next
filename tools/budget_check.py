#!/usr/bin/env python3
"""Nexus 机器可判定红线：产物体积预算与性能/CI 基线比较。

用法：
  tools/budget_check.py --config-only           # 校验预算配置（sanity/CI，无需构建产物）
  tools/budget_check.py [--json]                # 校验配置并检查当前工作区里存在的产物
  tools/budget_check.py --self-test             # 自检：超预算失败、缺产物 NOT_RUN、相对阈值有效
  tools/budget_check.py --record-artifact <id> <path>
  tools/budget_check.py --measurements-json <file>  # 传入 benchmark 实测 {id: value} 后比较

设计原则：
- 预算文件是版本化的唯一事实来源；配置错误、重复 id 直接失败。
- 产物不存在 -> NOT_RUN（不伪装 PASS）；required=true 时视为 FAIL。
- benchmark 没有对应实测数据 -> NOT_RUN；有数据但超阈值 -> FAIL。
"""
from __future__ import annotations

import argparse
import json
import math
import pathlib
import sys
import tempfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "docs/measurements/budgets.json"


def load_config(path: pathlib.Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    validate_config(data)
    return data


def finite_number(value: Any, *, positive: bool = True) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value) and (value > 0 if positive else value >= 0)
    except OverflowError:
        return False


def validate_config(data: dict[str, Any]) -> None:
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise ValueError("预算配置 schema 必须为 1")
    artifacts = data.get("artifacts")
    benchmarks = data.get("benchmarks")
    if not isinstance(artifacts, list) or not isinstance(benchmarks, list):
        raise ValueError("预算配置必须包含 artifacts 和 benchmarks 数组")
    seen: set[str] = set()
    for item in artifacts + benchmarks:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
            raise ValueError(f"预算条目缺少 id: {item!r}")
        if item["id"] in seen:
            raise ValueError(f"预算 id 重复: {item['id']}")
        seen.add(item["id"])
    for item in artifacts:
        if not isinstance(item.get("path"), str) or not item["path"]:
            raise ValueError(f"artifact {item['id']} 缺少 path")
        relative = pathlib.PurePath(item["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"artifact {item['id']} 的 path 必须在工作区内")
        if "required" in item and type(item["required"]) is not bool:
            raise ValueError(f"artifact {item['id']} 的 required 必须是布尔值")
        if "max_bytes" not in item:
            raise ValueError(f"artifact {item['id']} 缺少 max_bytes（未配置请显式写 null）")
        max_bytes = item.get("max_bytes")
        if max_bytes is not None and (type(max_bytes) is not int or max_bytes <= 0):
            raise ValueError(f"artifact {item['id']} 的 max_bytes 必须是正整数或 null")
        if item.get("required") and max_bytes is None:
            raise ValueError(f"artifact {item['id']} required=true 时必须设置 max_bytes")
    for item in benchmarks:
        if "max_relative" not in item and "min_relative" not in item:
            raise ValueError(f"benchmark {item['id']} 需要 max_relative 或 min_relative")
        for key in ("max_relative", "min_relative"):
            if key in item and not finite_number(item[key]):
                raise ValueError(f"benchmark {item['id']} 的 {key} 必须为有限正数")
        if item.get("baseline") is not None and not finite_number(item["baseline"]):
            raise ValueError(f"benchmark {item['id']} 的 baseline 必须为有限正数")
        if "max_relative" in item and "min_relative" in item:
            raise ValueError(f"benchmark {item['id']} 不能同时设置 max_relative 和 min_relative")


def check_artifacts(config: dict[str, Any], root: pathlib.Path) -> list[dict[str, Any]]:
    results = []
    for item in config["artifacts"]:
        file_path = root / item["path"]
        if item.get("max_bytes") is None:
            results.append({"id": item["id"], "status": "NOT_CONFIGURED", "path": item["path"]})
            continue
        if not file_path.is_file():
            status = "FAIL" if item.get("required") else "NOT_RUN"
            reason = "required artifact missing" if item.get("required") else "artifact not built"
            results.append({"id": item["id"], "status": status, "path": item["path"], "reason": reason})
            continue
        size = file_path.stat().st_size
        status = "PASS" if size <= item["max_bytes"] else "FAIL"
        results.append({
            "id": item["id"], "status": status, "path": item["path"],
            "bytes": size, "max_bytes": item["max_bytes"],
            "delta_bytes": size - item["max_bytes"],
        })
    return results


def check_benchmarks(config: dict[str, Any], measurements: dict[str, Any] | None) -> list[dict[str, Any]]:
    results = []
    if measurements is None:
        measurements = {}
    if not isinstance(measurements, dict):
        raise ValueError("benchmark measurements 必须是 id 到数值的对象")
    for key, value in measurements.items():
        if not finite_number(value, positive=False):
            raise ValueError(f"benchmark {key} 的实测值必须为有限非负数")
    for item in config["benchmarks"]:
        if item.get("baseline") is None:
            results.append({"id": item["id"], "status": "NOT_CONFIGURED", "reason": "no baseline"})
            continue
        if item["id"] not in measurements:
            results.append({"id": item["id"], "status": "NOT_RUN", "reason": "no measurement"})
            continue
        baseline = float(item["baseline"])
        actual = float(measurements[item["id"]])
        if "max_relative" in item:
            limit = baseline * float(item["max_relative"])
            if not math.isfinite(limit):
                raise ValueError(f"benchmark {item['id']} 的阈值溢出")
            ok = actual <= limit
            threshold = f"<= {limit:g} ({item['max_relative']}x baseline)"
        else:
            limit = baseline * float(item["min_relative"])
            if not math.isfinite(limit):
                raise ValueError(f"benchmark {item['id']} 的阈值溢出")
            ok = actual >= limit
            threshold = f">= {limit:g} ({item['min_relative']}x baseline)"
        results.append({
            "id": item["id"], "status": "PASS" if ok else "FAIL",
            "actual": actual, "baseline": baseline, "threshold": threshold,
        })
    return results


def record_artifact(config_path: pathlib.Path, artifact_id: str, artifact_path: pathlib.Path) -> None:
    data = json.loads(config_path.read_text(encoding="utf-8"))
    validate_config(data)
    matches = [item for item in data["artifacts"] if item["id"] == artifact_id]
    if not matches:
        raise ValueError(f"找不到 artifact id: {artifact_id}")
    if not artifact_path.is_file():
        raise ValueError(f"产物不存在: {artifact_path}")
    matches[0]["max_bytes"] = artifact_path.stat().st_size
    validate_config(data)
    config_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="nexus-budget-") as tmp:
        root = pathlib.Path(tmp)
        config = {
            "schema": 1,
            "artifacts": [
                {"id": "ok", "path": "ok.bin", "max_bytes": 4, "required": False},
                {"id": "big", "path": "big.bin", "max_bytes": 4, "required": False},
                {"id": "missing", "path": "missing.bin", "max_bytes": 4, "required": False},
                {"id": "required_missing", "path": "nope.bin", "max_bytes": 4, "required": True},
                {"id": "unconfigured", "path": "x.bin", "max_bytes": None, "required": False},
            ],
            "benchmarks": [
                {"id": "lat", "max_relative": 1.2, "baseline": 100},
                {"id": "thr", "min_relative": 0.8, "baseline": 100},
                {"id": "nobase", "max_relative": 1.2},
            ],
        }
        validate_config(config)
        (root / "ok.bin").write_bytes(b"1234")
        (root / "big.bin").write_bytes(b"12345")
        results = {r["id"]: r["status"] for r in check_artifacts(config, root)}
        assert results == {
            "ok": "PASS", "big": "FAIL", "missing": "NOT_RUN",
            "required_missing": "FAIL", "unconfigured": "NOT_CONFIGURED",
        }, results
        bench = {r["id"]: r["status"] for r in check_benchmarks(config, {"lat": 119, "thr": 81})}
        assert bench == {"lat": "PASS", "thr": "PASS", "nobase": "NOT_CONFIGURED"}, bench
        bench = {r["id"]: r["status"] for r in check_benchmarks(config, {"lat": 121, "thr": 79})}
        assert bench == {"lat": "FAIL", "thr": "FAIL", "nobase": "NOT_CONFIGURED"}, bench
        # 配置错误必须 fail-closed。
        for broken in (
            {"schema": 2, "artifacts": [], "benchmarks": []},
            {"schema": 1, "artifacts": [{"id": "a", "path": "a"}], "benchmarks": []},
            {"schema": 1, "artifacts": [{"id": "a", "path": "a"}, {"id": "a", "path": "b"}], "benchmarks": []},
            {"schema": 1, "artifacts": [{"id": "a", "path": "a", "max_bytes": None, "required": True}], "benchmarks": []},
            {"schema": 1, "artifacts": [{"id": "a", "path": "../a", "max_bytes": 1}], "benchmarks": []},
            {"schema": 1, "artifacts": [{"id": "a", "path": "a", "max_bytes": True}], "benchmarks": []},
            {"schema": 1, "artifacts": [], "benchmarks": [{"id": "b", "max_relative": float("inf")}]},
            {"schema": 1, "artifacts": [], "benchmarks": [{"id": "b", "min_relative": 0.8, "baseline": 0}]},
        ):
            try:
                validate_config(broken)
            except ValueError:
                pass
            else:
                raise AssertionError(f"invalid config accepted: {broken!r}")
        for bad in (float("nan"), float("inf"), -1, True, "100"):
            try:
                check_benchmarks(config, {"lat": bad})
            except ValueError:
                pass
            else:
                raise AssertionError(f"invalid measurement accepted: {bad!r}")
    print("budget_check self-test PASS：超预算失败、缺产物 NOT_RUN、required 缺失失败、相对阈值与配置校验均有效")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nexus artifact and benchmark budgets")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--config-only", action="store_true")
    parser.add_argument("--measurements-json")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--record-artifact", nargs=2, metavar=("ID", "PATH"))
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    if args.record_artifact:
        try:
            record_artifact(pathlib.Path(args.config), args.record_artifact[0], pathlib.Path(args.record_artifact[1]))
        except ValueError as error:
            print(f"错误：{error}", file=sys.stderr)
            return 1
        print(f"已记录 {args.record_artifact[0]} 的基线体积到 {args.config}")
        return 0
    try:
        config = load_config(pathlib.Path(args.config))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"预算配置错误：{error}", file=sys.stderr)
        return 1
    if args.config_only:
        print(f"预算配置有效：{len(config['artifacts'])} 个产物，{len(config['benchmarks'])} 个基准")
        return 0
    try:
        measurements = None
        if args.measurements_json:
            measurements = json.loads(pathlib.Path(args.measurements_json).read_text(encoding="utf-8"))
        artifacts = check_artifacts(config, pathlib.Path(args.root))
        benchmarks = check_benchmarks(config, measurements)
    except (OSError, ValueError) as error:
        print(f"预算检查错误：{error}", file=sys.stderr)
        return 1
    report = {"artifacts": artifacts, "benchmarks": benchmarks}
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for item in artifacts + benchmarks:
            detail = item.get("reason") or item.get("threshold") or ""
            print(f"{item['id']}: {item['status']} {detail}".rstrip())
    failed = [item for item in artifacts + benchmarks if item["status"] == "FAIL"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
