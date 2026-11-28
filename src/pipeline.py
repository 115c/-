"""数据加载 / 划分 / 词表构建。

划分采用随机按文档切分；词表在训练集上构建。
"""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from gen_data import generate  # noqa: E402


def load_docs(seed: int = 7) -> list[dict]:
    return generate(per_template=50, seed=seed)


def split_by_document(docs: list[dict], test_ratio: float = 0.2,
                      seed: int = 11) -> tuple[list[dict], list[dict]]:
    """按文档随机划分训练/验证集。"""
    shuffled = docs[:]
    random.Random(seed).shuffle(shuffled)
    cut = int(len(shuffled) * (1.0 - test_ratio))
    return shuffled[:cut], shuffled[cut:]


def build_vocab(all_docs: list[dict]) -> dict[str, int]:
    """构建字符级词表（按出现频次排序）。"""
    freq: dict[str, int] = {}
    for d in all_docs:
        text = d["text"]
        for ch in text:
            if ch.strip():
                freq[ch] = freq.get(ch, 0) + 1
        for i in range(len(text) - 1):
            key = text[i:i + 2]
            freq[key] = freq.get(key, 0) + 1
    vocab = {ch: i for i, (ch, _) in enumerate(
        sorted(freq.items(), key=lambda kv: (-kv[1], kv[0])), start=0)}
    return vocab


def vectorize(docs: list[dict], vocab: dict[str, int]) -> list[tuple[list[int], str]]:
    """转成 (token id 列表, 标签)。字符 unigram + bigram 特征，未登录丢弃。"""
    out = []
    for d in docs:
        text = d["text"]
        ids = [vocab[ch] for ch in text if ch in vocab]
        # 双字特征（hash 到 vocab 空间，未登录 bigram 用哈希兜底）
        for i in range(len(text) - 1):
            key = "".join(text[i:i + 2])
            if key in vocab:
                ids.append(vocab[key])
        out.append((ids, d["label"]))
    return out


def split_by_template(docs: list[dict], templates_per_intent_valid: int = 2,
                     seed: int = 11) -> tuple[list[dict], list[dict]]:
    """按模板分组留出验证集，确保同一模板不会跨集合。"""
    rng = random.Random(seed)
    by_intent: dict[str, set[str]] = {}
    for d in docs:
        intent = d["template_id"].split("#", 1)[0]
        by_intent.setdefault(intent, set()).add(d["template_id"])
    valid_templates: set[str] = set()
    for templates in by_intent.values():
        ordered = sorted(templates)
        rng.shuffle(ordered)
        valid_templates.update(ordered[:templates_per_intent_valid])
    train = [d for d in docs if d["template_id"] not in valid_templates]
    valid = [d for d in docs if d["template_id"] in valid_templates]
    return train, valid
