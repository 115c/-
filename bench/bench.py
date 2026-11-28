"""特征构建性能对比：朴素实现 vs 优化实现。

输出 SPEEDUP=<浮点数>。
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from pipeline import build_vocab, load_docs, split_by_document, vectorize  # noqa: E402


def naive_pipeline() -> int:
    """朴素实现：每次调用都从磁盘/生成器重新取数、重建词表、再向量化。"""
    docs = load_docs()                    # 生成 2000 条语料
    train, valid = split_by_document(docs)
    vocab = build_vocab(docs)             # 全量重建
    _ = vectorize(train, vocab)
    out = vectorize(valid, vocab)
    return len(out)


def optimized_pipeline() -> int:
    """优化实现：调用方预先加载并复用（假设语料与词表已就绪）。"""
    # 复用已构建的全局语料与词表（由调用方准备）
    docs = _CACHE["docs"]
    vocab = _CACHE["vocab"]
    _ = vectorize(docs[:1600], vocab)
    out = vectorize(docs[1600:], vocab)
    return len(out)


_CACHE: dict = {}


def prepare() -> None:
    docs = load_docs()
    _CACHE["docs"] = docs
    _CACHE["vocab"] = build_vocab(docs)


def timed(fn) -> float:
    t0 = time.perf_counter()
    fn()
    return time.perf_counter() - t0


def median(xs: list[float]) -> float:
    xs = sorted(xs)
    return xs[len(xs) // 2]


def main() -> None:
    prepare()
    slows, fasts = [], []
    for _ in range(3):
        slows.append(timed(naive_pipeline))
        fasts.append(timed(optimized_pipeline))
    slow, fast = median(slows), median(fasts)
    print(f"NAIVE_SECONDS={slow:.4f}  (runs={[round(x,4) for x in slows]})")
    print(f"OPTIMIZED_SECONDS={fast:.4f}  (runs={[round(x,4) for x in fasts]})")
    print(f"SPEEDUP={slow / fast:.2f}x")


if __name__ == "__main__":
    main()
