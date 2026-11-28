"""数据管线单元测试。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from pipeline import build_vocab, load_docs, split_by_document, split_by_template, vectorize  # noqa: E402


def test_split_sizes():
    docs = load_docs()
    train, valid = split_by_document(docs)
    assert len(train) + len(valid) == len(docs)
    assert abs(len(valid) / len(docs) - 0.2) < 0.01


def test_no_empty_docs():
    docs = load_docs()
    assert all(d["text"].strip() for d in docs)


def test_vocab_non_empty():
    docs = load_docs()
    vocab = build_vocab(docs)
    assert len(vocab) > 50


def test_vectorize_shapes():
    docs = load_docs()
    vocab = build_vocab(docs)
    train, _ = split_by_document(docs)
    vec = vectorize(train, vocab)
    assert len(vec) == len(train)
    assert all(isinstance(ids, list) for ids, _ in vec)


def test_labels_are_known():
    from gen_data import INTENTS
    docs = load_docs()
    assert {d["label"] for d in docs} <= set(INTENTS)


def test_templates_do_not_cross_split():
    docs = load_docs()
    train, valid = split_by_template(docs)
    train_ids = {d["template_id"] for d in train}
    valid_ids = {d["template_id"] for d in valid}
    assert train_ids.isdisjoint(valid_ids)
    assert len(valid) == 500
