"""统一本地模型入口：按 config.LLM_BACKEND 在 Ollama(4B) 与 transformers(0.5B) 间切换。

模型只负责生成，不参与治理决策；权限拦截由决策柱的确定性代码硬执行。
generate 签名保持稳定，引擎与测试均通过本函数调用，便于统一 mock。
"""
from config import LLM_BACKEND

_tf_state = {"tokenizer": None, "model": None, "device": None}


def generate(prompt, max_new_tokens=128):
    if LLM_BACKEND == "ollama":
        from llm_ollama import generate as _ollama_generate
        return _ollama_generate(prompt, max_new_tokens)
    return _generate_transformers(prompt, max_new_tokens)


def device_info():
    if LLM_BACKEND == "ollama":
        from llm_ollama import device_info as _ollama_info
        return _ollama_info()
    return _transformers_device_info()


# -------- transformers 后端：Qwen2.5-0.5B --------
def _ensure_transformers():
    if _tf_state["model"] is not None:
        return
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from config import MODEL_PATH

    tokenizer = AutoTokenizer.from_pretrained(MODEL_PATH)
    model = AutoModelForCausalLM.from_pretrained(MODEL_PATH)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)
    model.eval()
    _tf_state.update(tokenizer=tokenizer, model=model, device=device)


def _transformers_device_info():
    _ensure_transformers()
    return {"device": _tf_state["device"],
            "dtype": str(next(_tf_state["model"].parameters()).dtype)}


def _generate_transformers(prompt, max_new_tokens=128):
    import torch

    _ensure_transformers()
    tokenizer = _tf_state["tokenizer"]
    model = _tf_state["model"]
    device = _tf_state["device"]

    messages = [{"role": "user", "content": prompt}]
    text = tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True)
    inputs = tokenizer(text, return_tensors="pt").to(device)
    with torch.no_grad():
        out = model.generate(
            **inputs, max_new_tokens=max_new_tokens, do_sample=False)
    new_tokens = out[0][inputs["input_ids"].shape[1]:]
    return tokenizer.decode(new_tokens, skip_special_tokens=True).strip()


def last_meta():
    """读取当前模型后端的推理元数据，不参与治理决策。"""
    if LLM_BACKEND == "ollama":
        from llm_ollama import last_meta as _ollama_last_meta
        return _ollama_last_meta()
    return {}
