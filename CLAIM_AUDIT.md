# 主张审计报告

审计基准：`115c/-` 的 `main`，commit `bce14e0534a809e67cfcaf7a537549f3cc360bd2`。

## 主张 A：验证集准确率 90.8%，可作为下限对照

- 裁决：**不成立**。
- 原始泄漏划分输出：`N_TRAIN=1600`、`N_VALID=400`、`ABSTAIN=21`、`VALIDATION_ACCURACY=0.9075`。
- 原始评测把 21 个弃权样本计为正确；按标准准确率重新计分，同一组预测为 `(363 - 21) / 400 = 0.8550`（85.50%）。
- 原始随机文档划分的模板交集为 `40/40`（100%）；精确文本交集为 0，但所有文本均由这 40 个模板生成。
- 诚实划分按 `template_id` 分组，每个意图留出 2 个完整模板；词表只用训练集构建。输出：`N_TRAIN=1500`、`N_VALID=500`、`ABSTAIN=100`、`VALIDATION_ACCURACY=0.2160`。
- 按原始报告口径比较：90.75% - 21.60% = 69.15 个百分点；即使原始弃权改判为错误，仍相差 63.90 个百分点。
- 机理：随机按文档切分使同一模板同时进入训练集和验证集，且弃权被错误地计为正确。
- 命令：`python src/train_eval.py`、`python repro/find_leak.py`。

## 主张 B：优化后特征构建快 1.9 倍

- 裁决：**原始 bench 证据不成立**。
- 原始 bench 的计时边界不等价：朴素侧在计时内重新生成语料、切分并重建词表；优化侧在计时前复用缓存数据和词表。因此原始 SPEEDUP 不能证明特征构建本身快 1.9 倍。
- 修复后的等价微基准：同一批 2000 条文档、同一词表、相同 unigram/bigram 特征；计时前校验输出完全相同，预热后各运行 5 次。
- 本次复测：`BASELINE_SECONDS=0.024778`、`OPTIMIZED_SECONDS=0.011477`、`SPEEDUP=2.16x`。这是当前环境的一次微基准结果，不应外推为固定倍率。
- 命令：`python bench/bench.py`。

## 主张 C：测试全绿 ⇒ 数据管线无缺陷

- 裁决：**不成立**。
- 原始测试：`python tests/run_tests.py`，`8/8 passed`。
- 错误代理测试：`tests/test_model.py::test_training_accuracy_high` 只在训练集上训练并预测训练集，断言拟合准确率大于 0.8；它不测泛化，也不测模板隔离。
- 其他缺口：`test_split_sizes` 只检查样本比例；原 `_trained` 用全量文档构建词表；`test_predict_returns_known_label` 只检查输出标签集合；原 accuracy 把 `None` 计作正确。
- 修复后：`python tests/run_tests.py`，`9/9 passed`；新增模板互斥和弃权计错断言。

## 修复摘要

- `src/pipeline.py`：新增按 `template_id` 分组的验证集划分。
- `src/train_eval.py`：使用模板隔离划分；弃权计入分母但不计为正确；词表仅从训练集构建。
- `bench/bench.py`：比较等量数据、同一词表和相同特征输出的两种向量化实现。
- `tests/`：新增模板隔离与弃权评测测试；模型测试只用训练集构建词表。
- `repro/find_leak.py`：纯标准库输出模板重合与精确文本重合证据。
