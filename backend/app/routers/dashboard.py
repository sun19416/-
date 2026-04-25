from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import current_user
from ..models import TrafficRecord, User
from ..time_display import local_hour_bucket, local_month_day_bucket


router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def _risk_distribution_levels_1_to_5(db: Session) -> list[dict]:
    """始终返回 1～5 级，缺档计数为 0，便于前端柱状图固定五档展示。"""
    rows = (
        db.query(TrafficRecord.risk_level, func.count(TrafficRecord.id))
        .group_by(TrafficRecord.risk_level)
        .all()
    )
    counts = {int(level): int(c) for level, c in rows}
    return [{"level": lv, "count": counts.get(lv, 0)} for lv in range(1, 6)]


@router.get("/overview")
def overview(db: Session = Depends(get_db), _: User = Depends(current_user)):
    total = db.query(func.count(TrafficRecord.id)).scalar() or 0
    abnormal = db.query(func.count(TrafficRecord.id)).filter(TrafficRecord.label != "normal").scalar() or 0
    attacks = db.query(func.count(TrafficRecord.id)).filter(TrafficRecord.attack_type != "normal").scalar() or 0
    high_risk = db.query(func.count(TrafficRecord.id)).filter(TrafficRecord.risk_level >= 4).scalar() or 0

    risk = _risk_distribution_levels_1_to_5(db)

    attack_types = (
        db.query(TrafficRecord.attack_type, func.count(TrafficRecord.id))
        .group_by(TrafficRecord.attack_type)
        .order_by(desc(func.count(TrafficRecord.id)))
        .all()
    )
    attack_dist = [{"name": t, "value": c} for t, c in attack_types]

    return {
        "total": total,
        "abnormal": abnormal,
        "attacks": attacks,
        "high_risk": high_risk,
        "risk_distribution": risk,
        "attack_distribution": attack_dist,
    }


@router.get("/month-summary")
def month_summary(db: Session = Depends(get_db), _: User = Depends(current_user)):
    now = datetime.utcnow()
    start = now - timedelta(days=30)
    rows = (
        db.query(TrafficRecord)
        .filter(TrafficRecord.ts >= start)
        .order_by(TrafficRecord.ts.asc())
        .all()
    )
    by_day: dict[str, dict[str, int]] = {}
    for row in rows:
        key = local_month_day_bucket(row.ts)
        if key not in by_day:
            by_day[key] = {"total": 0, "abnormal": 0, "attack": 0}
        by_day[key]["total"] += 1
        if row.label != "normal":
            by_day[key]["abnormal"] += 1
        if row.attack_type != "normal":
            by_day[key]["attack"] += 1
    labels = sorted(by_day.keys())
    return {
        "labels": labels,
        "total": [by_day[k]["total"] for k in labels],
        "abnormal": [by_day[k]["abnormal"] for k in labels],
        "attack": [by_day[k]["attack"] for k in labels],
    }


@router.get("/ip-top10")
def ip_top10(db: Session = Depends(get_db), _: User = Depends(current_user)):
    rows = (
        db.query(TrafficRecord.src_ip, func.count(TrafficRecord.id))
        .group_by(TrafficRecord.src_ip)
        .order_by(desc(func.count(TrafficRecord.id)))
        .limit(10)
        .all()
    )
    return [{"ip": ip, "count": cnt} for ip, cnt in rows]


@router.get("/geo")
def geo(db: Session = Depends(get_db), _: User = Depends(current_user)):
    rows = (
        db.query(TrafficRecord.country, func.count(TrafficRecord.id), func.avg(TrafficRecord.risk_level))
        .group_by(TrafficRecord.country)
        .order_by(desc(func.count(TrafficRecord.id)))
        .limit(20)
        .all()
    )
    result = []
    for country, count, avg_risk in rows:
        result.append(
            {
                "country": country,
                "count": int(count),
                "avg_threat": round(float(avg_risk or 0), 2),
            }
        )
    return result


@router.get("/threat-intel")
def threat_intel(db: Session = Depends(get_db), _: User = Depends(current_user)):
    cnt_expr = func.count(TrafficRecord.id)
    avg_risk_expr = func.avg(TrafficRecord.risk_level)
    high_risk_rows = (
        db.query(TrafficRecord.src_ip, avg_risk_expr, cnt_expr)
        .group_by(TrafficRecord.src_ip)
        .having(cnt_expr >= 2)
        .order_by(desc(avg_risk_expr))
        .limit(20)
        .all()
    )
    high_risk_ips = [
        {"ip": ip, "threat_score": round(float(score), 2), "count": count}
        for ip, score, count in high_risk_rows
    ]

    pattern_rows = (
        db.query(TrafficRecord.attack_type, func.count(TrafficRecord.id))
        .filter(TrafficRecord.attack_type != "normal")
        .group_by(TrafficRecord.attack_type)
        .order_by(desc(func.count(TrafficRecord.id)))
        .all()
    )
    patterns = [{"name": p, "value": c} for p, c in pattern_rows]

    t_start = datetime.utcnow() - timedelta(days=7)
    tr_rows = (
        db.query(TrafficRecord.risk_level, TrafficRecord.ts)
        .filter(TrafficRecord.ts >= t_start)
        .all()
    )
    hour_vals: dict[str, list[float]] = {}
    for risk, ts in tr_rows:
        h = local_hour_bucket(ts)
        hour_vals.setdefault(h, []).append(float(risk))
    hours_sorted = sorted(hour_vals.keys())
    risk_time = [
        {"hour": h, "risk": round(sum(hour_vals[h]) / len(hour_vals[h]), 2)} for h in hours_sorted
    ]
    return {
        "high_risk_ips": high_risk_ips,
        "pattern_distribution": patterns,
        "risk_time_distribution": risk_time,
    }
