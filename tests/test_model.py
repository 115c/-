"""模型单元测试。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from model import MultinomialNB  # noqa: E402
from pipeline import build_vocab, load_docs, split_by_document, vectorize  # noqa: E402


def _trained():
    docs = load_docs()
    train, valid = split_by_document(docs)
    vocab = build_vocab(docs)
    clf = MultinomialNB().fit(vectorize(train, vocab), vocab_size=len(vocab))
    return clf, vocab, train, valid


def test_predict_returns_known_label():
    clf, vocab, _, valid = _trained()
    preds = clf.predict(vectorize(valid, vocab))
    assert all(p is None or p in clf.classes for p in preds)


def test_training_accuracy_high():
    """在训练集上应能拟合得不错（>0.8）。"""
    clf, vocab, train, _ = _trained()
    preds = clf.predict(vectorize(train, vocab))
    gold = [g for _, g in vectorize(train, vocab)]
    acc = sum(1 for p, g in zip(preds, gold) if p == g) / len(gold)
    assert acc > 0.8


def test_reproducible():
    docs1 = load_docs()
    docs2 = load_docs()
    assert [d["text"] for d in docs1] == [d["text"] for d in docs2]
