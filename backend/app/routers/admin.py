from datetime import datetime
from io import StringIO

import pandas as pd
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ..data_reset import reset_all_except_users
from ..database import get_db
from ..deps import admin_user, current_user
from ..logger import write_log
from ..models import Session as UserSession, SystemLog, TrafficRecord, User
from ..schemas import UserOut, UpdateUserAdminIn, DeleteUserIn


router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/users", response_model=list[UserOut])
def users(_: User = Depends(admin_user), db: Session = Depends(get_db)):
    return db.query(User).order_by(User.created_at.desc()).all()


@router.post("/users/delete")
def delete_user(payload: DeleteUserIn, admin_user: User = Depends(admin_user), db: Session = Depends(get_db)):
    target_user = db.query(User).filter(User.id == payload.user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="用户不存在")
    if target_user.id == admin_user.id:
        raise HTTPException(status_code=400, detail="不能删除自己")
    db.query(UserSession).filter(UserSession.user_id == target_user.id).delete(synchronize_session=False)
    db.delete(target_user)
    db.commit()
    write_log(db, action="USER_DELETE", message=f"用户 {target_user.username} 被删除", username=admin_user.username)
    return {"ok": True, "message": f"用户 {target_user.username} 已删除"}


@router.post("/users/update-admin")
def update_user_admin(payload: UpdateUserAdminIn, admin_user: User = Depends(admin_user), db: Session = Depends(get_db)):
    target_user = db.query(User).filter(User.id == payload.user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="用户不存在")
    if target_user.id == admin_user.id:
        raise HTTPException(status_code=400, detail="不能修改自己的管理员状态")
    old_status = target_user.is_admin
    target_user.is_admin = payload.is_admin
    db.commit()
    write_log(
        db,
        action="USER_UPDATE_ADMIN",
        message=f"用户 {target_user.username} 的管理员权限已从 {old_status} 改为 {payload.is_admin}",
        username=admin_user.username,
    )
    return {"ok": True, "message": f"用户 {target_user.username} 的管理员权限已更新"}


@router.get("/logs")
def logs(limit: int = 100, _: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(SystemLog).order_by(desc(SystemLog.ts)).limit(min(limit, 500)).all()
    return [
        {
            "id": row.id,
            "time": row.ts.isoformat(),
            "level": row.level,
            "action": row.action,
            "message": row.message,
            "username": row.username,
        }
        for row in rows
    ]


@router.post("/data/reset-all")
def reset_all_data_keep_users(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    """
    删除除用户账号外的业务数据：全部会话、流量、系统日志、训练模型 pkl，
    并重置流量模式为模拟。users 表不修改（保留登录与管理员标记）。
    执行后当前登录 token 会失效，需重新登录。
    """
    user_count = db.query(User).count()
    stats = reset_all_except_users(db)
    write_log(
        db,
        action="DATA_RESET_ALL",
        message=f"保留用户数={user_count} | {stats}",
        username=user.username,
    )
    return {"ok": True, "users_preserved": user_count, **stats}


@router.post("/traffic/clear")
def clear_traffic_history(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    """删除全部历史流量记录（traffic_records）。仅管理员。"""
    deleted = db.query(TrafficRecord).delete(synchronize_session=False)
    db.commit()
    write_log(
        db,
        action="TRAFFIC_CLEAR",
        message=f"已清空流量历史，共删除 {deleted} 条",
        username=user.username,
    )
    return {"ok": True, "deleted": deleted}


@router.get("/history")
def history(limit: int = 200, _: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(TrafficRecord).order_by(desc(TrafficRecord.ts)).limit(min(limit, 1000)).all()
    return [
        {
            "id": row.id,
            "time": row.ts.isoformat(),
            "src_ip": row.src_ip,
            "dst_ip": row.dst_ip,
            "protocol": row.protocol,
            "attack_type": row.attack_type,
            "risk_level": row.risk_level,
            "score": row.threat_score,
        }
        for row in rows
    ]


@router.get("/history/export")
def export_history(_: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(TrafficRecord).order_by(desc(TrafficRecord.ts)).limit(5000).all()
    data = [
        {
            "id": row.id,
            "time": row.ts.isoformat(),
            "src_ip": row.src_ip,
            "dst_ip": row.dst_ip,
            "src_port": row.src_port,
            "dst_port": row.dst_port,
            "protocol": row.protocol,
            "attack_type": row.attack_type,
            "label": row.label,
            "risk_level": row.risk_level,
            "confidence": row.confidence,
            "threat_score": row.threat_score,
            "country": row.country,
        }
        for row in rows
    ]
    df = pd.DataFrame(data)
    buffer = StringIO()
    df.to_csv(buffer, index=False)
    buffer.seek(0)
    filename = f"traffic_history_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
