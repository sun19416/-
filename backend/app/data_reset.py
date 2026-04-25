"""
清空业务数据，保留 users 表（账号：用户名、密码哈希及 id/is_admin/created_at 等字段）。
会删除：登录会话、流量记录、系统日志、models/*.pkl，并重置流量模式为模拟。
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session as OrmSession

from .config import MODELS_DIR
from .models import Session as UserLoginSession
from .models import SystemLog, TrafficRecord
from .traffic_mode_store import set_traffic_mode


def reset_all_except_users(db: OrmSession) -> dict[str, int]:
    n_sess = db.query(UserLoginSession).delete(synchronize_session=False)
    n_tr = db.query(TrafficRecord).delete(synchronize_session=False)
    n_log = db.query(SystemLog).delete(synchronize_session=False)
    db.commit()

    set_traffic_mode("simulation", None)

    n_models = 0
    md = Path(MODELS_DIR)
    if md.is_dir():
        for p in md.glob("*.pkl"):
            try:
                p.unlink()
                n_models += 1
            except OSError:
                pass

    return {
        "sessions": int(n_sess),
        "traffic_records": int(n_tr),
        "system_logs": int(n_log),
        "model_pkl_removed": int(n_models),
    }
