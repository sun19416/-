"""
从 CIC-IDS-2018 CICFlowMeter CSV 读取流记录，映射为与系统一致的 39 维特征向量。
列名以官方 TrafficForML_CICFlowMeter 导出为准；无直接对应列时用 0 或派生量占位。
"""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np
import pandas as pd

from .config import CIC_DATASET_DIR
from .feature_config import ATTACK_TYPES, FEATURE_NAMES

logger = logging.getLogger(__name__)

TYPE_TO_ID = {name: i for i, name in enumerate(ATTACK_TYPES)}


def cic_label_to_type_id(label: object) -> int:
    s = str(label).strip().lower()
    if "benign" in s or s == "bening":
        return TYPE_TO_ID["normal"]
    if "ftp-brute" in s:
        return TYPE_TO_ID["ftp_brute_force"]
    if "ssh-brute" in s or "ssh.brute" in s:
        return TYPE_TO_ID["ssh_brute_force"]
    if "heartbleed" in s:
        return TYPE_TO_ID["heartbleed"]
    if "bot" in s:
        return TYPE_TO_ID["bot"]
    if "dos-hulk" in s:
        return TYPE_TO_ID["dos_hulk"]
    if "dos-goldeneye" in s:
        return TYPE_TO_ID["dos_goldeneye"]
    if "dos-slowloris" in s:
        return TYPE_TO_ID["dos_slowloris"]
    if "dos-slowhttp" in s:
        return TYPE_TO_ID["dos_slowhttp"]
    if "ddos-loic-http" in s:
        return TYPE_TO_ID["ddos_loic_http"]
    if "ddos-loic-udp" in s:
        return TYPE_TO_ID["ddos_loic_udp"]
    if "ddos-hoic" in s:
        return TYPE_TO_ID["ddos_hoic"]
    if "brute force -web" in s:
        return TYPE_TO_ID["web_brute_force"]
    if "brute force -xss" in s:
        return TYPE_TO_ID["web_xss"]
    if "sql injection" in s:
        return TYPE_TO_ID["sql_injection"]
    if "infiltration" in s or "infilteration" in s:
        return TYPE_TO_ID["infiltration"]
    if "brute" in s:
        return TYPE_TO_ID["ftp_brute_force"]
    if "dos" in s or "ddos" in s:
        return TYPE_TO_ID["dos_hulk"]
    return TYPE_TO_ID["normal"]


def _f(row: pd.Series, col: str, default: float = 0.0) -> float:
    try:
        v = row.get(col, default)
        if pd.isna(v):
            return default
        x = float(v)
        if not np.isfinite(x):
            return default
        return x
    except (TypeError, ValueError):
        return default


def cic_row_to_features(row: pd.Series) -> np.ndarray:
    """单行 CSV -> (39,) 与 FEATURE_NAMES 顺序一致。"""
    tot_fwd = _f(row, "Tot Fwd Pkts")
    tot_bwd = _f(row, "Tot Bwd Pkts")
    tot_pkts = max(tot_fwd + tot_bwd, 1.0)
    proto = int(_f(row, "Protocol"))
    dst_port = _f(row, "Dst Port")
    flow_dur = _f(row, "Flow Duration")
    dur_sec = flow_dur / 1e6

    syn = _f(row, "SYN Flag Cnt")
    ack = _f(row, "ACK Flag Cnt")
    fin = _f(row, "FIN Flag Cnt")
    rst = _f(row, "RST Flag Cnt")
    psh = _f(row, "PSH Flag Cnt")
    urg = _f(row, "URG Flag Cnt")
    ece = _f(row, "ECE Flag Cnt")
    cwe = _f(row, "CWE Flag Count")

    init_fwd = _f(row, "Init Fwd Win Byts")
    init_bwd = _f(row, "Init Bwd Win Byts")
    iat_mean = _f(row, "Flow IAT Mean")
    iat_max = _f(row, "Flow IAT Max")

    vec = np.zeros(len(FEATURE_NAMES), dtype=float)
    vec[0] = dur_sec
    vec[1] = _f(row, "TotLen Fwd Pkts")
    vec[2] = _f(row, "TotLen Bwd Pkts")
    vec[3] = tot_pkts
    vec[4] = _f(row, "Pkt Len Mean")
    vec[5] = _f(row, "Pkt Len Min")
    vec[6] = _f(row, "Pkt Len Max")
    vec[7] = np.log1p(max(_f(row, "Flow Byts/s"), 0.0))
    vec[8] = _f(row, "Flow Pkts/s")
    vec[9] = iat_mean / 1e6
    vec[10] = _f(row, "Flow IAT Std") / 1e6
    vec[11] = syn
    vec[12] = ack
    vec[13] = fin
    vec[14] = rst
    vec[15] = psh
    vec[16] = urg
    vec[17] = ece
    vec[18] = cwe
    vec[19] = _f(row, "Down/Up Ratio")
    vec[20] = np.log1p(max(dst_port, 0.0)) / 15.0
    vec[21] = 0.0
    vec[22] = 0.0
    vec[23] = (init_fwd + init_bwd) / 2.0 / 65535.0
    vec[24] = abs(init_fwd - init_bwd) / 65535.0
    vec[25] = rst / tot_pkts
    vec[26] = 0.0
    vec[27] = 0.0
    vec[28] = 0.0
    vec[29] = 0.0
    vec[30] = 1.0 if proto == 1 else 0.0
    vec[31] = 1.0 if proto == 17 else 0.0
    vec[32] = 1.0 if proto == 6 else 0.0
    vec[33] = rst / tot_pkts
    vec[34] = 0.0
    vec[35] = 0.0
    vec[36] = rst / tot_pkts
    vec[37] = np.log1p(max(abs(_f(row, "Pkt Len Var")), 0.0))
    vec[38] = iat_max / (iat_mean + 1e-6)

    return np.clip(vec, -50.0, 50.0)


def list_cic_csv_files(directory: Path | None = None) -> list[Path]:
    root = directory or CIC_DATASET_DIR
    if not root.is_dir():
        return []
    return sorted(root.glob("*.csv"))


def load_cic_training_arrays(
    max_total_rows: int = 120_000,
    max_rows_per_file: int = 25_000,
    directory: Path | None = None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    从目录下所有 CICFlowMeter CSV 抽样读取。
    返回 X (n,39), y_bin (n,), y_type (n,) 整型类别下标。
    """
    files = list_cic_csv_files(directory)
    if not files:
        raise FileNotFoundError(f"未找到 CIC CSV 目录: {directory or CIC_DATASET_DIR}")

    chunks: list[pd.DataFrame] = []
    remaining = max_total_rows
    for path in files:
        if remaining <= 0:
            break
        n = min(max_rows_per_file, remaining)
        try:
            df = pd.read_csv(path, nrows=n, low_memory=False)
        except Exception as e:
            logger.warning("跳过文件 %s: %s", path, e)
            continue
        if df.empty or "Label" not in df.columns:
            continue
        chunks.append(df)
        remaining -= len(df)

    if not chunks:
        raise ValueError("未能从 CIC CSV 读取有效行")

    data = pd.concat(chunks, ignore_index=True)
    data.replace([np.inf, -np.inf], np.nan, inplace=True)
    data.dropna(subset=["Label"], inplace=True)
    if len(data) < 500:
        raise ValueError(f"CIC 有效样本过少: {len(data)}")

    X = np.stack([cic_row_to_features(data.iloc[i]) for i in range(len(data))], axis=0)
    y_type = np.array([cic_label_to_type_id(data.iloc[i]["Label"]) for i in range(len(data))], dtype=int)
    y_bin = (y_type != TYPE_TO_ID["normal"]).astype(int)

    logger.info("已加载 CIC 训练矩阵: n=%s, 正例率=%.3f", len(X), y_bin.mean())
    return X, y_bin, y_type


def cic_dataset_available() -> bool:
    return bool(list_cic_csv_files())
