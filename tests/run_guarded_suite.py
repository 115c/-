"""在当前项目目录执行回归测试，并显式禁用网络与真实模型推理。

用法：python tests/run_guarded_suite.py
测试内显式 mock 的 llm.generate 不受影响；任何未 mock 的调用都会立即失败。
"""
from __future__ import annotations

import pathlib
import socket
import sys
import unittest
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _blocked(*args, **kwargs):
    raise RuntimeError("NMB-01-Verifier-0.2 guard: external network/model inference disabled")


socket.create_connection = _blocked
socket.socket.connect = _blocked
urllib.request.urlopen = _blocked

import llm  # noqa: E402  (import only after project root is added)
llm.generate = _blocked


def main() -> int:
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
