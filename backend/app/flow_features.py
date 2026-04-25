"""从 Scapy 报文列表提取与系统一致的 39 维特征（模拟流与网卡抓包共用）。"""

from __future__ import annotations

import math
import random

from scapy.all import ICMP, IP, Raw, TCP, UDP

from .feature_config import FEATURE_NAMES


def _calibrate_risk_level(attack_type: str, anomaly_score: float, scenario: str) -> int:
    if attack_type == "normal":
        return 1
    s = max(0.0, float(anomaly_score))
    if scenario == "port_scan":
        if s < 1.2:
            return 2
        if s < 2.0:
            return 3
        if s < 3.0:
            return 4
        return 5
    if scenario == "sql_injection":
        if s < 1.3:
            return 2
        if s < 2.2:
            return 3
        if s < 3.2:
            return 4
        return 5
    if s < 1.1:
        return 2
    if s < 1.9:
        return 3
    if s < 2.8:
        return 4
    return 5


def _payload_entropy(payload: bytes) -> float:
    if not payload:
        return 0.0
    total = len(payload)
    freq: dict[int, int] = {}
    for b in payload:
        freq[b] = freq.get(b, 0) + 1
    entropy = 0.0
    for cnt in freq.values():
        p = cnt / total
        entropy -= p * math.log2(max(p, 1e-12))
    return entropy


def _scapy_flags_to_label(flag_samples: list[str]) -> str:
    if not flag_samples:
        return "-"
    top = max(set(flag_samples), key=flag_samples.count)
    f = top.upper()
    if "S" in f and "A" in f:
        return "SYN,ACK"
    if "A" in f and "P" in f:
        return "ACK,PSH"
    if "S" in f:
        return "SYN"
    if "A" in f:
        return "ACK"
    if "F" in f:
        return "FIN"
    if "R" in f:
        return "RST"
    if "P" in f:
        return "PSH"
    return "-"


def _extract_features_from_packets(
    packets: list,
    gaps: list[float],
    src_port: int,
    dst_port: int,
    scenario: str,
) -> tuple[dict[str, float], str]:
    if not packets:
        return {k: 0.0 for k in FEATURE_NAMES}, "-"

    sizes = [float(len(bytes(p))) for p in packets]
    packet_count = len(packets)
    duration = max(sum(gaps), 0.002)
    avg_pkt = sum(sizes) / packet_count
    min_pkt = min(sizes)
    max_pkt = max(sizes)
    flow_rate = sum(sizes) / duration
    pkt_rate = packet_count / duration
    inter_mean = sum(gaps) / len(gaps)
    inter_std = (sum((g - inter_mean) ** 2 for g in gaps) / len(gaps)) ** 0.5

    tcp_flags: list[str] = []
    ttls: list[float] = []
    windows: list[float] = []
    payload_entropies: list[float] = []
    tcp_cnt = udp_cnt = icmp_cnt = 0
    http_cnt = https_cnt = dns_cnt = 0
    rst_cnt = syn_cnt = ack_cnt = fin_cnt = psh_cnt = urg_cnt = ece_cnt = cwr_cnt = 0

    for pkt in packets:
        if IP in pkt:
            ttls.append(float(pkt[IP].ttl))
        raw = bytes(pkt[Raw].load) if Raw in pkt else b""
        payload_entropies.append(_payload_entropy(raw))
        if TCP in pkt:
            tcp_cnt += 1
            windows.append(float(pkt[TCP].window))
            fs = str(pkt[TCP].flags)
            tcp_flags.append(fs)
            if "S" in fs:
                syn_cnt += 1
            if "A" in fs:
                ack_cnt += 1
            if "F" in fs:
                fin_cnt += 1
            if "R" in fs:
                rst_cnt += 1
            if "P" in fs:
                psh_cnt += 1
            if "U" in fs:
                urg_cnt += 1
            if "E" in fs:
                ece_cnt += 1
            if "C" in fs:
                cwr_cnt += 1
            if pkt[TCP].dport == 80:
                http_cnt += 1
            if pkt[TCP].dport == 443:
                https_cnt += 1
        elif UDP in pkt:
            udp_cnt += 1
            if pkt[UDP].dport == 53:
                dns_cnt += 1
        elif ICMP in pkt:
            icmp_cnt += 1

    ttl_mean = sum(ttls) / len(ttls) if ttls else 0.0
    ttl_std = (sum((v - ttl_mean) ** 2 for v in ttls) / len(ttls)) ** 0.5 if ttls else 0.0
    window_mean = sum(windows) / len(windows) if windows else 0.0
    window_std = (sum((v - window_mean) ** 2 for v in windows) / len(windows)) ** 0.5 if windows else 0.0
    payload_entropy = sum(payload_entropies) / len(payload_entropies) if payload_entropies else 0.0
    burstiness = inter_std / (inter_mean + 1e-6)

    src_bytes = sum(sizes)
    dst_bytes = src_bytes * random.uniform(0.18, 0.95)
    src_port_entropy = 0.0
    dst_port_entropy = 0.0 if scenario != "port_scan" else random.uniform(2.0, 4.2)
    retrans_rate = random.uniform(0.18, 0.42) if scenario == "dos" else random.uniform(0.0, 0.06)
    fragment_rate = random.uniform(0.08, 0.2) if scenario == "dos" else random.uniform(0.0, 0.03)
    failed_conn_ratio = min(1.0, syn_cnt / max(ack_cnt + 1, 1))
    same_src_conn_rate = (
        random.uniform(0.72, 0.98) if scenario in {"dos", "brute_force"} else random.uniform(0.18, 0.6)
    )
    same_dst_conn_rate = (
        random.uniform(0.82, 0.99) if scenario in {"dos", "port_scan"} else random.uniform(0.2, 0.68)
    )
    conn_reset_rate = rst_cnt / max(tcp_cnt, 1)

    features: dict[str, float] = {
        "duration": duration,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "packet_count": float(packet_count),
        "avg_pkt_size": avg_pkt,
        "min_pkt_size": min_pkt,
        "max_pkt_size": max_pkt,
        "flow_rate": flow_rate,
        "pkt_rate": pkt_rate,
        "inter_arrival_mean": inter_mean,
        "inter_arrival_std": inter_std,
        "tcp_syn": float(syn_cnt),
        "tcp_ack": float(ack_cnt),
        "tcp_fin": float(fin_cnt),
        "tcp_rst": float(rst_cnt),
        "tcp_psh": float(psh_cnt),
        "tcp_urg": float(urg_cnt),
        "tcp_ece": float(ece_cnt),
        "tcp_cwr": float(cwr_cnt),
        "src_port_entropy": src_port_entropy,
        "dst_port_entropy": dst_port_entropy,
        "ttl_mean": ttl_mean,
        "ttl_std": ttl_std,
        "window_mean": window_mean,
        "window_std": window_std,
        "retrans_rate": retrans_rate,
        "fragment_rate": fragment_rate,
        "dns_req_rate": dns_cnt / packet_count,
        "http_req_rate": http_cnt / packet_count,
        "https_req_rate": https_cnt / packet_count,
        "icmp_rate": icmp_cnt / packet_count,
        "udp_rate": udp_cnt / packet_count,
        "tcp_rate": tcp_cnt / packet_count,
        "failed_conn_ratio": failed_conn_ratio,
        "same_src_conn_rate": same_src_conn_rate,
        "same_dst_conn_rate": same_dst_conn_rate,
        "conn_reset_rate": conn_reset_rate,
        "payload_entropy": payload_entropy,
        "burstiness": burstiness,
    }

    if scenario == "live":
        total_b = float(sum(sizes))
        features["retrans_rate"] = min(1.0, rst_cnt / max(tcp_cnt, 1))
        features["fragment_rate"] = 0.0
        features["same_src_conn_rate"] = 1.0
        features["same_dst_conn_rate"] = 1.0
        features["src_port_entropy"] = 0.0
        features["dst_port_entropy"] = 0.0
        features["src_bytes"] = total_b * 0.52
        features["dst_bytes"] = total_b * 0.48

    return {k: float(features.get(k, 0.0)) for k in FEATURE_NAMES}, _scapy_flags_to_label(tcp_flags)
