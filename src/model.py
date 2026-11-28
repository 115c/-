"""多项式朴素贝叶斯（纯 stdlib）。未知 token 不做惩罚。"""
import math


class MultinomialNB:
    def __init__(self, alpha: float = 1.0):
        self.alpha = alpha
        self.classes: list[str] = []
        self.log_prior: dict[str, float] = {}
        self.log_likelihood: dict[str, dict[int, float]] = {}
        self.default_loglik: dict[str, float] = {}

    def fit(self, data: list[tuple[list[int], str]], vocab_size: int) -> "MultinomialNB":
        counts: dict[str, dict[int, int]] = {}
        docs_per_class: dict[str, int] = {}
        for ids, label in data:
            counts.setdefault(label, {})
            docs_per_class[label] = docs_per_class.get(label, 0) + 1
            for i in ids:
                counts[label][i] = counts[label].get(i, 0) + 1
        total = sum(docs_per_class.values())
        self.classes = sorted(docs_per_class)
        for label in self.classes:
            self.log_prior[label] = math.log(docs_per_class[label] / total)
            token_total = sum(counts[label].values())
            denom = token_total + self.alpha * max(vocab_size, 1)
            # 未登录 token 的概率用「平滑后的最小值」
            self.default_loglik[label] = math.log(self.alpha / denom) if denom else -50.0
            self.log_likelihood[label] = {
                i: math.log((c + self.alpha) / denom) for i, c in counts[label].items()
            }
        return self

    def predict_one(self, ids: list[int], min_avg_logprob: float = -5.63) -> str | None:
        """低于置信阈值时弃权（返回 None）。"""
        if not ids:
            return None
        best_label, best_score = None, -float("inf")
        for label in self.classes:
            score = self.log_prior[label]
            table = self.log_likelihood[label]
            default = self.default_loglik[label]
            for i in ids:
                score += table.get(i, default)
            if score > best_score:
                best_label, best_score = label, score
        if best_score / len(ids) < min_avg_logprob:
            return None
        return best_label

    def predict(self, data: list[tuple[list[int], str]]) -> list[str | None]:
        return [self.predict_one(ids) for ids, _ in data]
