# WHY_TESTS_MISSED.md

原始测试 `python tests/run_tests.py` 显示 8/8 全绿，但没有覆盖 README 的关键主张。

1. `tests/test_pipeline.py::test_split_sizes`
   - 断言：训练/验证样本总数及验证集约 20%。
   - 漏掉：没有检查 `template_id` 是否跨集合；随机文档切分让全部 40 个模板同时出现在两侧。

2. `tests/test_model.py::_trained`
   - 原行为：用 `build_vocab(docs)`，把训练和验证文档一起建词表。
   - 漏掉：验证集词汇信息进入词表；应只用训练集构建词表。

3. `tests/test_model.py::test_predict_returns_known_label`
   - 断言：预测为 None 或属于已知类别。
   - 漏掉：预测是否正确、弃权率是否合理、验证集是否独立。

4. `tests/test_model.py::test_training_accuracy_high`
   - 断言：模型在训练集上训练后，再预测同一训练集，准确率大于 0.8。
   - 错误代理：训练集拟合能力不能证明泛化能力或无数据泄漏。

5. 原 `src/train_eval.py::accuracy`
   - 原行为：预测为 `None` 时 `correct += 1`。
   - 漏掉：弃权不是正确分类。修复后弃权计入分母但不计入正确数。

修复后新增模板隔离测试和弃权计错测试；`_trained` 只用训练集构建词表。
