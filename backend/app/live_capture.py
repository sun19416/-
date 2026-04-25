"""网卡抓包：时间窗内选取报文最多的五元组流，提取特征并生成 TrafficRecord。"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from datetime import datetime

import numpy as np
from scapy.all import ICMP, IP, TCP, UDP, sniff

from .detection import HybridIntrusionDetector, serialize_feature_vector
from .feature_config import FEATURE_NAMES
from .flow_features import _calibrate_risk_level, _extract_features_from_packets
from .ip_country import public_and_country_label
from .models import TrafficRecord

logger = logging.getLogger(__name__)

MIN_FLOW_PACKETS = 2


def list_capture_interfaces() -> list[str]:
    try:
        from scapy.interfaces import get_if_list

        return [str(x) for x in get_if_list()]
    except Exception as e:
        logger.warning("列举网卡失败: %s", e)
        return []


def sniff_window(iface: str | None, timeout: float) -> list:
    kwargs: dict = {"timeout": float(timeout), "store": True}
    if iface:
        kwargs["iface"] = iface
    try:
        return list(sniff(**kwargs))
    except Exception as e:
        logger.warning("抓包失败（需管理员权限 / Npcap 等）: %s", e)
        return []


def _flow_key(pkt) -> tuple | None:
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if TCP in pkt:
        t = pkt[TCP]
        return (ip.src, ip.dst, "TCP", int(t.sport), int(t.dport))
    if UDP in pkt:
        u = pkt[UDP]
        return (ip.src, ip.dst, "UDP", int(u.sport), int(u.dport))
    if ICMP in pkt:
        ic = pkt[ICMP]
        pseudo = int(ic.type) * 256 + int(ic.code)
        return (ip.src, ip.dst, "ICMP", 0, pseudo)
    return None


def _best_flow(pkts: list) -> tuple[tuple | None, list]:
    flows: dict[tuple, list] = defaultdict(list)
    for p in pkts:
        k = _flow_key(p)
        if k:
            flows[k].append(p)
    if not flows:
        return None, []
    key, lst = max(flows.items(), key=lambda kv: len(kv[1]))
    if len(lst) < MIN_FLOW_PACKETS:
        return None, []
    lst.sort(key=lambda p: float(getattr(p, "time", 0.0) or 0.0))
    return key, lst


def _inter_packet_gaps(pkts: list, window_sec: float) -> list[float]:
    if len(pkts) < 2:
        return [max(window_sec, 0.002)]
    gaps: list[float] = []
    for i in range(1, len(pkts)):
        t0 = getattr(pkts[i - 1], "time", None)
        t1 = getattr(pkts[i], "time", None)
        if t0 is not None and t1 is not None:
            gaps.append(max(1e-6, float(t1) - float(t0)))
        else:
            gaps.append(max(1e-6, window_sec / max(len(pkts) - 1, 1)))
    return gaps


def record_from_capture_window(
    detector: HybridIntrusionDetector,
    pkts: list,
    window_seconds: float,
) -> TrafficRecord | None:
    if len(pkts) < MIN_FLOW_PACKETS:
        return None
    key, flow_pkts = _best_flow(pkts)
    if not key or len(flow_pkts) < MIN_FLOW_PACKETS:
        return None

    src_ip, dst_ip, proto, sport, dport = key
    gaps = _inter_packet_gaps(flow_pkts, window_seconds)
    features, tcp_flags = _extract_features_from_packets(
        flow_pkts, gaps, sport, dport, scenario="live"
    )
    feature_array = [features[name] for name in FEATURE_NAMES]
    detect = detector.detect(np.array(feature_array, dtype=float), traffic_source="capture")
    attack_type = detect.attack_type
    label = detect.label
    reason = detect.reason

    if label == "normal":
        risk_level = 1
    else:
        risk_level = _calibrate_risk_level(attack_type, detect.anomaly_score, "normal")

    is_public, country = public_and_country_label(src_ip)

    return TrafficRecord(
        ts=datetime.utcnow(),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=int(sport),
        dst_port=int(dport) if proto != "ICMP" else 0,
        protocol=proto,
        duration=float(features["duration"]),
        packet_size=float(features["avg_pkt_size"]),
        interval_time=float(features["inter_arrival_mean"]),
        rate=float(features["flow_rate"]),
        tcp_flags=tcp_flags if proto == "TCP" else "-",
        is_public_src=is_public,
        country=country,
        attack_type=attack_type,
        label=label,
        risk_level=risk_level,
        confidence=detect.confidence,
        anomaly_score=detect.anomaly_score,
        threat_score=detect.threat_score,
        feature_vector=serialize_feature_vector(features),
        reconstruction_top5=json.dumps(detect.reconstruction_top5, ensure_ascii=False),
        reason=f"{reason} [网卡抓包:{len(flow_pkts)} pkts]",
    )
