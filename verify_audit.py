"""独立只读审计校验器：不执行迁移、不写入数据库。"""
import argparse
import json
import sqlite3
from pathlib import Path

import store


def main():
    parser = argparse.ArgumentParser(description="五柱审计日志只读完整性校验")
    parser.add_argument("--db", required=True, help="audit.sqlite 路径")
    parser.add_argument("--checkpoint", default=None, help="外部检查点 JSON 路径（可选）")
    args = parser.parse_args()
    db_path = Path(args.db).resolve()
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        result = store.verify_audit_log(conn, checkpoint_path=args.checkpoint)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        conn.close()


if __name__ == "__main__":
    main()
