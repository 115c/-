"""模型单元测试。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from model import MultinomialNB  # noqa: E402
from pipeline import build_vocab, load_docs, split_by_template, vectorize  # noqa: E402
from train_eval import accuracy  # noqa: E402


def _trained():
    docs = load_docs()
    train, valid = split_by_template(docs)
    vocab = build_vocab(train)
    clf = MultinomialNB().fit(vectorize(train, vocab), vocab_size=len(vocab))
    return clf, vocab, train, valid


def test_predict_returns_known_label():
    clf, vocab, _, valid = _trained()
    preds = clf.predict(vectorize(valid, vocab))
    assert all(p is None or p in clf.classes for p in preds)


def test_abstentions_are_not_counted_as_correct():
    score, abstain = accuracy([None, "退款", "物流"], ["退款", "退款", "物流"])
    assert score == 2 / 3
    assert abstain == 1


def test_reproducible():
    docs1 = load_docs()
    docs2 = load_docs()
    assert [d["text"] for d in docs1] == [d["text"] for d in docs2]
