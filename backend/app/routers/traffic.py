import json
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, rdpcap
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import current_user
from ..detection import load_feature_vector
from ..models import TrafficRecord, User
from ..schemas import TrafficDetailOut, TrafficOut
from ..time_display import local_hour_bucket


router = APIRouter(prefix="/api/traffic", tags=["traffic"])
MAX_PCAP_FILE_SIZE = 1024 * 1024 * 1024  # 1GB


@router.post("/analyze-pcap")
async def analyze_pcap(file: UploadFile = File(...), _: User = Depends(current_user)):
    name = (file.filename or "").lower()
    if not (name.endswith(".pcap") or name.endswith(".pcapng")):
        raise HTTPException(status_code=400, detail="仅支持 .pcap 或 .pcapng 文件")

    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="上传文件为空")
    if len(raw) > MAX_PCAP_FILE_SIZE:
        raise HTTPException(status_code=400, detail="文件过大，请控制在 1GB 以内")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(name).suffix or ".pcap") as fp:
            fp.write(raw)
            tmp_path = Path(fp.name)
        packets = rdpcap(str(tmp_path))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"数据包解析失败: {exc}") from exc
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    if len(packets) == 0:
        raise HTTPException(status_code=400, detail="数据包中没有可解析内容")

    proto_count: dict[str, int] = {}
    src_count: dict[str, int] = {}
    dst_count: dict[str, int] = {}
    dst_port_count: dict[str, int] = {}
    tcp_flag_count: dict[str, int] = {}
    arp_count = 0
    dns_count = 0
    suspicious = {"syn_flood": 0, "port_scan": 0, "sql_payload": 0}
    scan_ports_by_src: dict[str, set[int]] = {}

    for pkt in packets:
        if ARP in pkt:
            arp_count += 1
            proto_count["ARP"] = proto_count.get("ARP", 0) + 1

        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            src_count[src] = src_count.get(src, 0) + 1
            dst_count[dst] = dst_count.get(dst, 0) + 1

        if TCP in pkt:
            proto_count["TCP"] = proto_count.get("TCP", 0) + 1
            dport = int(pkt[TCP].dport)
            dst_port_count[str(dport)] = dst_port_count.get(str(dport), 0) + 1
            flags = str(pkt[TCP].flags)
            tcp_flag_count[flags] = tcp_flag_count.get(flags, 0) + 1
            if "S" in flags and "A" not in flags:
                suspicious["syn_flood"] += 1
            if IP in pkt:
                scan_ports_by_src.setdefault(pkt[IP].src, set()).add(dport)
            if pkt.haslayer("Raw"):
                payload = bytes(pkt["Raw"].load).lower()
                if b"union select" in payload or b" or 1=1" in payload or b"'--" in payload:
                    suspicious["sql_payload"] += 1
        elif UDP in pkt:
            proto_count["UDP"] = proto_count.get("UDP", 0) + 1
            dport = int(pkt[UDP].dport)
            dst_port_count[str(dport)] = dst_port_count.get(str(dport), 0) + 1
            if dport == 53:
                dns_count += 1
        elif ICMP in pkt:
            proto_count["ICMP"] = proto_count.get("ICMP", 0) + 1
        else:
            proto_count["其他"] = proto_count.get("其他", 0) + 1

        if DNS in pkt:
            dns_count += 1

    for port_set in scan_ports_by_src.values():
        if len(port_set) >= 15:
            suspicious["port_scan"] += 1

    pkt_total = len(packets)
    proto_distribution = [
        {"name": k, "value": v, "ratio": round(v / pkt_total, 4)}
        for k, v in sorted(proto_count.items(), key=lambda x: x[1], reverse=True)
    ]
    top_src = [{"ip": k, "count": v} for k, v in sorted(src_count.items(), key=lambda x: x[1], reverse=True)[:10]]
    top_dst = [{"ip": k, "count": v} for k, v in sorted(dst_count.items(), key=lambda x: x[1], reverse=True)[:10]]
    top_ports = [
        {"port": int(k), "count": v} for k, v in sorted(dst_port_count.items(), key=lambda x: x[1], reverse=True)[:10]
    ]
    top_flags = [{"flag": k, "count": v} for k, v in sorted(tcp_flag_count.items(), key=lambda x: x[1], reverse=True)[:8]]
    warnings = []
    if suspicious["syn_flood"] >= 120:
        warnings.append("检测到高频 SYN 报文，疑似 SYN Flood / DoS")
    if suspicious["port_scan"] > 0:
        warnings.append("检测到单源多端口快速访问，疑似端口扫描")
    if suspicious["sql_payload"] > 0:
        warnings.append("检测到疑似 SQL 注入载荷特征")
    if not warnings:
        warnings.append("未发现显著攻击特征（仅基于快速规则）")

    return {
        "filename": file.filename,
        "packet_count": pkt_total,
        "arp_count": arp_count,
        "dns_count": dns_count,
        "protocol_distribution": proto_distribution,
        "top_src_ips": top_src,
        "top_dst_ips": top_dst,
        "top_dst_ports": top_ports,
        "tcp_flags": top_flags,
        "warnings": warnings,
    }


@router.get("/latest", response_model=list[TrafficOut])
def latest(limit: int = 30, db: Session = Depends(get_db), _: User = Depends(current_user)):
    rows = db.query(TrafficRecord).order_by(desc(TrafficRecord.ts)).limit(min(limit, 200)).all()
    return rows


@router.get("/query", response_model=list[TrafficOut])
def query_traffic(
    attack_type: str | None = None,
    risk_level: int | None = None,
    protocol: str | None = None,
    country: str | None = None,
    label: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    limit: int = 100,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    q = db.query(TrafficRecord)
    if attack_type:
        q = q.filter(TrafficRecord.attack_type == attack_type)
    if risk_level is not None:
        q = q.filter(TrafficRecord.risk_level == risk_level)
    if protocol:
        q = q.filter(TrafficRecord.protocol == protocol)
    if country:
        q = q.filter(TrafficRecord.country == country)
    if label:
        q = q.filter(TrafficRecord.label == label)
    if src_ip:
        q = q.filter(TrafficRecord.src_ip == src_ip)
    if dst_ip:
        q = q.filter(TrafficRecord.dst_ip == dst_ip)
    rows = q.order_by(desc(TrafficRecord.ts)).limit(min(limit, 500)).all()
    return rows


@router.get("/stats/protocol")
def protocol_stats(db: Session = Depends(get_db), _: User = Depends(current_user)):
    rows = (
        db.query(TrafficRecord.protocol, func.count(TrafficRecord.id))
        .group_by(TrafficRecord.protocol)
        .order_by(desc(func.count(TrafficRecord.id)))
        .all()
    )
    return [{"name": protocol, "value": cnt} for protocol, cnt in rows]


@router.get("/stats/ports")
def port_top20(db: Session = Depends(get_db), _: User = Depends(current_user)):
    rows = (
        db.query(TrafficRecord.dst_port, func.count(TrafficRecord.id))
        .group_by(TrafficRecord.dst_port)
        .order_by(desc(func.count(TrafficRecord.id)))
        .limit(20)
        .all()
    )
    return [{"port": port, "count": cnt} for port, cnt in rows]


@router.get("/stats/metrics")
def metrics(db: Session = Depends(get_db), _: User = Depends(current_user)):
    rows = db.query(TrafficRecord).order_by(desc(TrafficRecord.ts)).limit(500).all()
    if not rows:
        return {
            "avg_duration": 0,
            "avg_packet_size": 0,
            "avg_interval": 0,
            "avg_rate": 0,
            "tcp_flags": [],
        }
    avg_duration = sum(r.duration for r in rows) / len(rows)
    avg_packet_size = sum(r.packet_size for r in rows) / len(rows)
    avg_interval = sum(r.interval_time for r in rows) / len(rows)
    avg_rate = sum(r.rate for r in rows) / len(rows)
    flag_map: dict[str, int] = {}
    for r in rows:
        flag_map[r.tcp_flags] = flag_map.get(r.tcp_flags, 0) + 1
    flags = [{"name": k, "value": v} for k, v in sorted(flag_map.items(), key=lambda x: x[1], reverse=True)]
    return {
        "avg_duration": round(avg_duration, 3),
        "avg_packet_size": round(avg_packet_size, 3),
        "avg_interval": round(avg_interval, 3),
        "avg_rate": round(avg_rate, 3),
        "tcp_flags": flags,
    }


@router.get("/stats/24h-trend")
def trend_24h(db: Session = Depends(get_db), _: User = Depends(current_user)):
    now = datetime.utcnow()
    start = now - timedelta(hours=24)
    rows = (
        db.query(TrafficRecord)
        .filter(TrafficRecord.ts >= start)
        .order_by(TrafficRecord.ts.asc())
        .all()
    )
    buckets: dict[str, dict[str, int]] = {}
    for row in rows:
        key = local_hour_bucket(row.ts)
        if key not in buckets:
            buckets[key] = {"total": 0, "abnormal": 0}
        buckets[key]["total"] += 1
        if row.label != "normal":
            buckets[key]["abnormal"] += 1
    labels = sorted(buckets.keys())
    return {
        "labels": labels,
        "total": [buckets[k]["total"] for k in labels],
        "abnormal": [buckets[k]["abnormal"] for k in labels],
    }


@router.get("/{record_id}", response_model=TrafficDetailOut)
def detail(record_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    row = db.query(TrafficRecord).filter(TrafficRecord.id == record_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="记录不存在")
    features = load_feature_vector(row.feature_vector)
    top5 = json.loads(row.reconstruction_top5 or "[]")
    return TrafficDetailOut(
        id=row.id,
        meta={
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
            "anomaly_score": row.anomaly_score,
            "threat_score": row.threat_score,
            "duration": row.duration,
            "packet_size": row.packet_size,
            "interval_time": row.interval_time,
            "rate": row.rate,
            "tcp_flags": row.tcp_flags,
            "is_public_src": row.is_public_src,
            "country": row.country,
            "region": row.region,
            "city": row.city,
        },
        feature_vector=features,
        reconstruction_top5=top5,
        reason=row.reason,
        evidence={
            "detection_basis": f"融合异常分数={row.anomaly_score:.3f}, 威胁评分={row.threat_score:.1f}",
            "feature_groups": "响应特征 / 连接特征 / 时间特征",
            "risk": row.risk_level,
            "confidence": row.confidence,
        },
    )
