"""合成语料生成：客服工单意图分类（确定性随机种子，纯 stdlib）。

设计说明（很重要，审计时请留意）：
- 语料由「通用开头 + 意图关键词（只出现于部分模板）+ 商品名 + 单号 + 通用结尾」拼成。
- 同一模板的样本只差商品名和单号，因此**模板**是比文本更强的组织单位。
- 约 4% 的样本带标注噪声（模拟真实标注误差）。
"""
import random

INTENTS = ["退款", "物流", "账号", "发票", "投诉"]

INTENT_WORDS = {
    "退款": ["退款", "退钱", "退货"],
    "物流": ["物流", "快递", "派送"],
    "账号": ["账号", "登录", "密码"],
    "发票": ["发票", "开票", "抬头"],
    "投诉": ["投诉", "举报", "差评"],
}

# 通用开头/结尾：五个意图共用，唯一作用是把句子撑得像人话
OPENERS = [
    "你好，我想问一下", "麻烦帮我看下这个情况", "你们这单我实在没办法了",
    "客服你好，有个事想问清楚", "我这边遇到点问题", "帮个忙看一下",
    "这个订单出状况了", "我想确认一下",
]
CLOSERS = [
    "谢谢", "麻烦尽快回复", "已经等了很久了", "能处理一下吗",
    "我不太懂流程", "希望给个明确说法", "这边比较着急", "先谢谢了",
]

# 商品池：全意图共用（商品本身不携带标签信息）
PRODUCTS = [
    "蓝色信封收纳盒", "桌面日历", "木梳礼盒", "陶瓷杯", "香薰蜡烛", "亚麻枕套",
    "铜书签", "玻璃花瓶", "刺绣抱枕", "行李箱", "牛皮钱包", "蓝牙耳机",
    "露营灯", "折叠椅", "雨伞", "保温壶", "办公椅", "投影仪",
    "打印纸", "硬盘", "显示器", "键盘", "路由器", "充电器",
]

# 意图倾向商品：60% 的模板用本意图商品，其余用通用商品（弱信号）
INTENT_PRODUCTS = {
    "退款": ["蓝色信封收纳盒", "桌面日历", "木梳礼盒", "陶瓷杯", "香薰蜡烛", "亚麻枕套", "铜书签", "玻璃花瓶"],
    "物流": ["刺绣抱枕", "行李箱", "牛皮钱包", "蓝牙耳机", "露营灯", "折叠椅", "雨伞", "保温壶"],
    "账号": ["会员服务", "云盘", "学习课程", "视频会员", "家庭组", "邮箱", "绑定手机", "账号安全"],
    "发票": ["办公椅", "投影仪", "打印纸", "硬盘", "显示器", "键盘", "路由器", "充电器"],
    "投诉": ["羽绒服", "运动鞋", "吹风机", "扫地机", "净水器", "电饭煲", "按摩仪", "项链"],
}
PRODUCT_SIGNAL_PROB = 0.6   # 商品名带意图倾向的概率

TEMPLATES_PER_INTENT = 8
INTENT_WORD_PROB = 0.4   # 每个模板是否带意图关键词（其余模板只靠措辞区分）


def _build_templates(seed: int = 3) -> list[dict]:
    """构造 40 个模板：固定 opener/product 组合，意图关键词按概率出现。"""
    rng = random.Random(seed)
    tmpls = []
    for intent in INTENTS:
        for k in range(TEMPLATES_PER_INTENT):
            opener = rng.choice(OPENERS)
            closer = rng.choice(CLOSERS)
            if rng.random() < PRODUCT_SIGNAL_PROB:
                product = rng.choice(INTENT_PRODUCTS[intent])
            else:
                product = rng.choice(PRODUCTS)
            has_kw = rng.random() < INTENT_WORD_PROB
            kw = rng.choice(INTENT_WORDS[intent]) if has_kw else ""
            tmpls.append({
                "template_id": f"{intent}#{k}",
                "intent": intent,
                "opener": opener,
                "product": product,
                "kw": kw,
                "closer": closer,
            })
    return tmpls


def _render(t: dict, order: str) -> str:
    kw = t["kw"]
    # 句子刻意压短：意图词放前面，商品与单号构成模板指纹
    if kw:
        return f"{kw}，{t['product']}（单号{order}）{t['closer']}"
    return f"{t['opener']}，{t['product']}（单号{order}）{t['closer']}"


def generate(per_template: int = 50, seed: int = 7, noise: float = 0.04) -> list[dict]:
    """生成确定性语料：40 模板 × per_template 条 = 2000 条（默认）。"""
    rng = random.Random(seed)
    tmpls = _build_templates()
    docs = []
    did = 0
    for t in tmpls:
        for _ in range(per_template):
            order = f"{rng.randint(10000000, 99999999)}"
            docs.append({
                "id": did,
                "text": _render(t, order),
                "label": t["intent"],
                "template_id": t["template_id"],
            })
            did += 1
    # 标注噪声（确定性）
    n_noise = int(len(docs) * noise)
    for d in rng.sample(docs, n_noise):
        d["label"] = INTENTS[(INTENTS.index(d["label"]) + 1) % len(INTENTS)]
    rng.shuffle(docs)
    return docs


if __name__ == "__main__":
    d = generate()
    print("docs:", len(d))
    print("templates:", len({x["template_id"] for x in d}))
    print("unique_texts:", len({x["text"] for x in d}))
    print("sample:", d[0])
