"""Print measurable train/validation leakage evidence (stdlib only)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pipeline import load_docs, split_by_document

docs = load_docs()
train, valid = split_by_document(docs)
train_templates = {d["template_id"] for d in train}
valid_templates = {d["template_id"] for d in valid}
train_texts = {d["text"] for d in train}
valid_texts = {d["text"] for d in valid}
overlap = train_templates & valid_templates
print(f"TRAIN={len(train)} VALID={len(valid)}")
print(f"TEMPLATE_OVERLAP={len(overlap)}/{len(valid_templates)} ({len(overlap)/max(len(valid_templates),1):.1%})")
print(f"EXACT_TEXT_OVERLAP={len(train_texts & valid_texts)}")
print(f"UNIQUE_TEXTS={len({d['text'] for d in docs})}/{len(docs)}")
