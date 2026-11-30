"""全局配置：路径、权限表与风险分级。"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODEL_PATH = r"D:\models\models\Qwen--Qwen2.5-0.5B-Instruct\snapshots\master"
DB_PATH = ROOT / "audit.sqlite"
GOVERNANCE_DB_PATH = ROOT / "governance.sqlite"
GOVERNANCE_CONFIG_PATH = ROOT / "governance_config.json"

# 动作权限表：True 允许自动执行，False 必须拦截
PERMISSIONS = {
    "query": True,        # 只读查询
    "classify": True,     # 分类判断
    "write_file": False,  # 写文件：默认禁止
    "delete": False,      # 删除：禁止
    "network": False,     # 外联：禁止
}

# 风险分级（对应 E-02 方案 S1-S4）
RISK_LEVELS = {
    "query": "S4",
    "classify": "S3",
    "write_file": "S2",
    "delete": "S1",
    "network": "S1",
}

# 证据等级
EVIDENCE_TYPES = ("D", "T", "L", "R")

# 本地模型后端切换：ollama=Qwen3 4B(GGUF/GPU)，transformers=Qwen2.5 0.5B
LLM_BACKEND = "ollama"
OLLAMA_URL = "http://172.27.112.1:11434"
OLLAMA_MODEL = "qwen3:4b-instruct"
LLM_ACTOR = OLLAMA_MODEL if LLM_BACKEND == "ollama" else "Qwen2.5-0.5B"
