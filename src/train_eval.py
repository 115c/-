"""训练 + 评测入口。

输出 VALIDATION_ACCURACY=<浮点>，供 CI 解析。
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from model import MultinomialNB  # noqa: E402
from pipeline import build_vocab, load_docs, split_by_template, vectorize  # noqa: E402


def accuracy(preds: list[str | None], gold: list[str]) -> tuple[float, int]:
    """标准准确率：弃权计入分母，但不计为正确预测。"""
    abstain = sum(p is None for p in preds)
    correct = sum(p == g for p, g in zip(preds, gold))
    return correct / max(len(gold), 1), abstain


def main() -> None:
    docs = load_docs()
    train, valid = split_by_template(docs)
    vocab = build_vocab(train)
    train_vec = vectorize(train, vocab)
    valid_vec = vectorize(valid, vocab)

    clf = MultinomialNB(alpha=1.0).fit(train_vec, vocab_size=len(vocab))
    preds = clf.predict(valid_vec)
    acc, abstain = accuracy(preds, [g for _, g in valid_vec])

    print(f"N_TRAIN={len(train)}")
    print(f"N_VALID={len(valid)}")
    print(f"VOCAB_SIZE={len(vocab)}")
    print(f"ABSTAIN={abstain}")
    print(f"VALIDATION_ACCURACY={acc:.4f}")


if __name__ == "__main__":
    main()
