"""Ollama 后端：经本地 HTTP API 调用 Qwen3 4B，使用标准库 urllib，零额外依赖。

同时保存最近一次推理的 timing/Token 元数据，供 E-02 延迟与成本测量使用。
"""
import json
import urllib.request

from config import OLLAMA_MODEL, OLLAMA_URL

_last_meta = {}


def generate(prompt, max_new_tokens=128):
    payload = {
        "model": OLLAMA_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"num_predict": max_new_tokens},
    }
    req = urllib.request.Request(
        OLLAMA_URL + "/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    _last_meta.clear()
    _last_meta.update({
        "total_duration_ns": data.get("total_duration"),
        "load_duration_ns": data.get("load_duration"),
        "eval_count": data.get("eval_count"),
        "eval_duration_ns": data.get("eval_duration"),
        "prompt_eval_count": data.get("prompt_eval_count"),
        "prompt_eval_duration_ns": data.get("prompt_eval_duration"),
        "done_reason": data.get("done_reason"),
    })
    return data["message"]["content"].strip()


def last_meta():
    return dict(_last_meta)


def device_info():
    return {"backend": "ollama", "model": OLLAMA_MODEL, "host": OLLAMA_URL}
