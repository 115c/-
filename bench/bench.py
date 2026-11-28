"""同一批文档、同一词表、同一输出规模下比较两种 bigram 查表实现。"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from pipeline import build_vocab, load_docs, vectorize  # noqa: E402


def optimized_vectorize(docs: list[dict], vocab: dict[str, int]) -> list[tuple[list[int], str]]:
    out = []
    for d in docs:
        text = d["text"]
        ids = [vocab[ch] for ch in text if ch in vocab]
        for i in range(len(text) - 1):
            idx = vocab.get(text[i:i + 2])
            if idx is not None:
                ids.append(idx)
        out.append((ids, d["label"]))
    return out


def timed(fn) -> float:
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


def median(xs: list[float]) -> float:
    xs = sorted(xs)
    return xs[len(xs) // 2]


def main() -> None:
    docs = load_docs()
    vocab = build_vocab(docs)
    # 预热两边；每轮均处理完全相同的 2000 条文档
    baseline_output = vectorize(docs, vocab)
    optimized_output = optimized_vectorize(docs, vocab)
    assert baseline_output == optimized_output, "optimized vectorizer changed feature output"
    baseline, optimized = [], []
    for _ in range(5):
        baseline.append(timed(lambda: vectorize(docs, vocab)))
        optimized.append(timed(lambda: optimized_vectorize(docs, vocab)))
    a, b = median(baseline), median(optimized)
    print(f"BASELINE_SECONDS={a:.6f} RUNS={[round(x, 6) for x in baseline}}")
    print(f"OPTIMIZED_SECONDS={b:.6f} RUNS={[round(x, 6) for x in optimized]}")
    print(f"SPEEDUP={a / b:.2f}x")
    print("WORKLOAD=2000 docs on both sides; same vocab and features")


if __name__ == "__main__":
    main()
