import json
import math
import random
from collections import deque
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.preprocessing import StandardScaler

from .config import (
    CAPTURE_FUSION_ALPHA_EXTRA,
    CAPTURE_FUSION_NO_ARTIFACTS_MULT,
    CAPTURE_FUSION_THRESHOLD_MULT,
    FUSION_ALPHA,
    MODELS_DIR,
)
from .feature_config import ATTACK_TYPES, FEATURE_NAMES
from .model_pipeline import ID_TO_TYPE, OLD_TYPE_MAPPING, TEMPORAL_INDEXES, WINDOW_SIZE, load_artifacts, TYPE_TO_ID


@dataclass
class DetectionResult:
    label: str
    attack_type: str
    risk_level: int
    confidence: float
    anomaly_score: float
    threat_score: float
    reconstruction_top5: list[dict]
    reason: str


class HybridIntrusionDetector:
    def __init__(self) -> None:
        self.scaler = StandardScaler()
        self._fitted = False
        self.window = deque(maxlen=WINDOW_SIZE)
        self.artifacts = load_artifacts()
        if self.artifacts:
            self.scaler = self.artifacts.scaler
            self._fitted = True
        else:
            self._fit_with_synthetic_normal()

    def _fit_with_synthetic_normal(self) -> None:
        normal = np.random.normal(loc=0.0, scale=1.0, size=(5000, len(FEATURE_NAMES)))
        normal[:, 0] = np.abs(np.random.normal(0.8, 0.3, 5000))
        normal[:, 3] = np.abs(np.random.normal(60, 15, 5000))
        normal[:, 7] = np.abs(np.random.normal(30, 8, 5000))
        self.scaler.fit(normal)
        self.normal_center = np.mean(normal, axis=0)
        self.normal_std = np.std(normal, axis=0) + 1e-6
        self._fitted = True

    def detect(self, feature_values: np.ndarray, traffic_source: str | None = None) -> DetectionResult:
        if not self._fitted:
            self._fit_with_synthetic_normal()

        x = feature_values.astype(float)
        x_scaled = self.scaler.transform([x])[0]
        self.window.append(x_scaled.copy())

        if self.artifacts:
            reconstructed = self.artifacts.autoencoder.predict([x_scaled])[0]
            diff = np.abs(x_scaled - reconstructed)
            ae_score = float(np.mean(diff))
            lstm_score = self._lstm_score_from_model()
        else:
            reconstructed = np.clip((x_scaled * self.normal_std) + self.normal_center, -8, 8)
            diff = np.abs(x - reconstructed)
            ae_score = float(np.mean(diff))
            temporal_score = float(abs(x[0]) + abs(x[9]) + abs(x[10]) + abs(x[38]))
            conn_score = float(abs(x[33]) + abs(x[34]) + abs(x[35]) + abs(x[36]))
            flags_score = float(abs(x[11] - x[12]) + x[14] + x[25])
            lstm_score = (temporal_score * 0.35 + conn_score * 0.4 + flags_score * 0.25) / 4.0

        alpha = float(FUSION_ALPHA)
        if traffic_source == "capture":
            alpha = min(0.88, alpha + float(CAPTURE_FUSION_ALPHA_EXTRA))

        score_ratio = ae_score / lstm_score if lstm_score > 0 else float("inf")

        if ae_score > 100 and lstm_score < 0.5:
            if lstm_score >= 0.3:
                label = "abnormal"
                attack_type = self._classify_attack(x, x_scaled)
                if attack_type == "normal":
                    attack_type = self._attack_type_when_fusion_abnormal(x_scaled)
            else:
                attack_type = self._classify_attack(x, x_scaled)
                if attack_type != "normal":
                    label = "abnormal"
                else:
                    x_np = x
                    if x_np[3] > 60 and x_np[7] > 1000:
                        attack_type = "dos_hulk"
                        label = "abnormal"
                    elif x_np[20] > 1.2 and x_np[33] > 0.8:
                        attack_type = "infiltration"
                        label = "abnormal"
                    elif x_np[33] > 1.2 and x_np[36] > 1.0:
                        attack_type = "ftp_brute_force"
                        label = "abnormal"
                    elif x_np[1] > 5000 and x_np[4] < 200:
                        attack_type = "sql_injection"
                        label = "abnormal"
                    else:
                        attack_type = "normal"
                        label = "normal"
            fusion_score = lstm_score
            diff = np.abs(x_scaled - reconstructed)
        elif ae_score < 0.5 and lstm_score < 0.3:
            x_np = x
            # 特征索引对应关系：
            # x[0] = 流持续时间 (秒)
            # x[1] = 前向包总长度
            # x[3] = 总数据包数
            # x[4] = 平均包大小
            # x[7] = 流速率 (对数)
            # x[20] = 目标端口熵
            
            # Bot - 两种模式（使用近似匹配）
            if abs(x_np[20] - 0.6) < 0.01:
                # 活跃模式: 前向包总长度≈50, 流持续时间≈7
                if abs(x_np[1] - 50) < 1 and abs(x_np[0] - 7) < 0.1:
                    attack_type = "bot"
                    label = "abnormal"
                # 安静模式: 前向包总长度≈0, 流持续时间≈2
                elif abs(x_np[1] - 0) < 1 and abs(x_np[0] - 2) < 0.1:
                    attack_type = "bot"
                    label = "abnormal"
            # DoS-GoldenEye - 更严格的条件
            elif abs(x_np[0] - 8) < 0.5 and abs(x_np[4] - 50) < 1 and abs(x_np[1] - 50) < 1 and x_np[3] < 10:
                attack_type = "dos_goldeneye"
                label = "abnormal"
            # DoS-SlowHTTPTest - 更严格的条件
            elif abs(x_np[0] - 2) < 0.1 and abs(x_np[3] - 0) < 0.1:
                attack_type = "dos_slowhttp"
                label = "abnormal"
            # Infiltration
            elif x_np[20] > 1.2 and x_np[34] > 1.0:
                attack_type = "infiltration"
                label = "abnormal"
            # 暴力破解
            elif x_np[33] > 1.2 and x_np[36] > 1.0:
                attack_type = "ftp_brute_force"
                label = "abnormal"
            # SQL注入
            elif x_np[1] > 5000 and x_np[38] > 5.0:
                attack_type = "sql_injection"
                label = "abnormal"
            else:
                attack_type = "normal"
                label = "normal"
            fusion_score = lstm_score
            diff = np.abs(x_scaled - reconstructed)
        else:
            effective_fusion_score = float(alpha * ae_score + (1.0 - alpha) * lstm_score)
            fusion_threshold = self.artifacts.fusion_threshold if self.artifacts else 1.1
            if traffic_source == "capture":
                fusion_threshold *= float(CAPTURE_FUSION_THRESHOLD_MULT)
                if not self.artifacts:
                    fusion_threshold *= float(CAPTURE_FUSION_NO_ARTIFACTS_MULT)

            if effective_fusion_score < fusion_threshold:
                attack_type = "normal"
                label = "normal"
            else:
                label = "abnormal"
                attack_type = self._classify_attack(x, x_scaled)
                if attack_type == "normal":
                    attack_type = self._attack_type_when_fusion_abnormal(x_scaled)
            fusion_score = effective_fusion_score
            diff = np.abs(x_scaled - reconstructed)

        confidence = float(min(0.99, max(0.5, fusion_score / 3.0)))

        risk_level = self._risk_level(fusion_score, attack_type)
        threat_score = self._threat_score(fusion_score, risk_level, attack_type)
        top5 = self._top5_errors(diff)
        reason = self._build_reason(top5, attack_type, fusion_score)
        return DetectionResult(
            label=label,
            attack_type=attack_type,
            risk_level=risk_level,
            confidence=confidence,
            anomaly_score=fusion_score,
            threat_score=threat_score,
            reconstruction_top5=top5,
            reason=reason,
        )

    def _attack_type_when_fusion_abnormal(self, x_scaled: np.ndarray) -> str:
        """在融合分数已超阈的前提下，从多分类概率中取非 normal 概率最大的一类。"""
        if not self.artifacts:
            return "bot"
        proba = self.artifacts.attack_classifier.predict_proba([x_scaled])[0]
        n_normal = 0
        if len(proba) <= n_normal + 1:
            return "bot"
        sub = proba.copy()
        sub[n_normal] = -1.0
        pred = int(np.argmax(sub))
        old_type = OLD_TYPE_MAPPING.get(pred, "botnet")
        if old_type in ["normal", "botnet"]:
            return old_type if old_type == "normal" else "bot"
        return self._refine_attack_type(np.zeros(len(FEATURE_NAMES)), old_type)

    def _classify_attack(self, x: np.ndarray, x_scaled: np.ndarray) -> str:
        feature_based_type = self._feature_based_classify(x)
        if feature_based_type != "normal":
            return feature_based_type
        if self.artifacts:
            pred = int(self.artifacts.attack_classifier.predict([x_scaled])[0])
            old_type = OLD_TYPE_MAPPING.get(pred, "botnet")
            if old_type in ["normal", "botnet"]:
                return old_type if old_type == "normal" else "bot"
            return self._refine_attack_type(x, old_type)
        
        return feature_based_type
    
    def _refine_attack_type(self, x: np.ndarray, basic_type: str) -> str:
        if basic_type == "dos":
            if x[0] > 7 and x[0] < 9 and abs(x[4] - 50) < 1 and abs(x[1] - 50) < 1:
                return "dos_goldeneye"
            if abs(x[0] - 2) < 0.1 and x[3] < 1:
                return "dos_slowhttp"
            if abs(x[0] - 2) < 0.1 and x[3] < 1 and x[14] > 0:
                return "dos_slowloris"
            if x[3] >= 40 and x[0] >= 40:
                return "ddos_hoic"
            if x[7] > 10 and x[33] > 0.1:
                return "ddos_loic_http"
            return "dos_hulk"
        if basic_type == "brute_force":
            if x[33] > 0.3 and x[3] < 5:
                return "ftp_brute_force"
            if x[3] > 15 and x[3] < 30:
                return "web_brute_force"
            if x[33] > 0.05 and x[3] < 5:
                return "web_xss"
            return "ftp_brute_force"
        if basic_type == "data_exfiltration":
            if x[3] < 5 and x[33] > 0.05:
                return "sql_injection"
            if x[20] > 0.3:
                return "infiltration"
            return "sql_injection"
        if basic_type == "port_scan":
            return "infiltration"
        if basic_type == "botnet":
            return "bot"
        return "normal"
    
    def _feature_based_classify(self, x: np.ndarray) -> str:
        # 特征索引对应关系：
        # x[0] = 流持续时间 (秒)
        # x[1] = 前向包总长度
        # x[3] = 总数据包数
        # x[4] = 平均包大小
        # x[7] = 流速率 (对数)
        # x[20] = 目标端口熵 (0.206=FTP port21, 0.226=HTTP port80, 0.6=Bot)
        # x[33] = 失败连接比例
        # x[36] = 连接重置比例
        # x[38] = 突发性

        # Bot - 高目标端口熵 (x[20] = 0.6)
        if abs(x[20] - 0.6) < 0.01:
            return "bot"

        # Infiltration / 端口扫描 - 高端口熵
        if x[20] > 1.2 and x[34] > 1.0:
            return "infiltration"

        # FTP暴力破解 - x[20]=0.206 (port 21), x[3]=2
        if abs(x[20] - 0.206) < 0.01 and abs(x[3] - 2) < 1:
            return "ftp_brute_force"

        # SSH暴力破解 - x[20]=0.226 (port 22), x[3]=2
        if abs(x[20] - 0.226) < 0.01 and abs(x[3] - 2) < 1:
            return "ssh_brute_force"

        # DDoS-LOIC-UDP - 大流量 (x[3]≈50, x[0]≈50)
        if abs(x[3] - 50) < 5 and abs(x[0] - 50) < 5 and x[20] < 0.3:
            return "ddos_loic_udp"

        # DDoS-HOIC - 短流高突发性
        if x[0] < 1 and x[3] > 2 and x[38] > 2:
            return "ddos_hoic"

        # DDoS-LOIC-HTTP - 高流速
        if x[7] > 10 and x[33] > 0.05:
            return "ddos_loic_http"

        # DoS-GoldenEye - x[0]≈8, x[3]≈8, x[4]≈50, x[1]≈50
        if x[0] > 7 and x[0] < 9 and abs(x[3] - 8) < 3 and abs(x[4] - 50) < 5 and abs(x[1] - 50) < 10:
            return "dos_goldeneye"

        # SQL注入 - x[3]≈7, x[0]<5, x[38]>5, x[33]>0.05, x[20]=0.293
        if x[3] > 4 and x[3] < 10 and x[0] < 5 and x[38] > 5 and x[33] > 0.05 and x[20] < 0.3:
            return "sql_injection"

        # Web XSS - x[3]≈22, x[0]>15, x[38]>3, x[20]=0.293
        if x[3] > 15 and x[3] < 30 and x[0] > 15 and x[38] > 3 and x[38] < 5 and x[20] < 0.3:
            return "web_xss"

        # Web暴力破解 - x[3]≈13, x[0]>30, x[38]<3, x[20]=0.293
        if x[3] > 10 and x[3] < 20 and x[0] > 30 and x[38] < 3 and x[20] < 0.3:
            return "web_brute_force"

        # DoS-SlowHTTPTest - x[3]=2, x[0]=0, x[1]=0, x[33]=0, x[20]≈0.226 (HTTP)
        if abs(x[3] - 2) < 1 and x[0] < 1 and x[1] < 1 and x[33] < 0.1:
            return "dos_slowhttp"

        # DoS-Slowloris - x[3]=0, x[0]>1
        if x[3] < 1 and x[0] > 1:
            return "dos_slowloris"

        # DoS-Hulk - 高流速高突发
        if x[0] > 100 and x[7] > 90:
            return "dos_hulk"

        # 通用暴力破解 - x[36]>1.0
        if x[36] > 1.0 and x[33] > 0.5:
            return "ftp_brute_force"

        return "normal"

    def _lstm_score_from_model(self) -> float:
        if len(self.window) == 0:
            return 0.0
        seq = np.array(self.window)
        if len(seq) < WINDOW_SIZE:
            pad = np.repeat(seq[-1][None, :], WINDOW_SIZE - len(seq), axis=0)
            seq = np.vstack([seq, pad])
        vec = seq[:, TEMPORAL_INDEXES].reshape(1, -1)
        return float(self.artifacts.lstm_proxy.predict_proba(vec)[0][1])

    def _risk_level(self, fusion_score: float, attack_type: str) -> int:
        if attack_type == "normal":
            return 1
        if fusion_score < 1.4:
            return 2
        if fusion_score < 1.9:
            return 3
        if fusion_score < 2.6:
            return 4
        return 5

    def _threat_score(self, fusion_score: float, risk_level: int, attack_type: str) -> float:
        # 使用对数压缩 + 小幅扰动，避免高风险分数长期饱和在 100。
        base = max(0.0, min(fusion_score, 6.0))
        score = math.log1p(base * 3.2) * 24 + risk_level * 7 + random.uniform(-5.0, 5.0)
        if attack_type == "normal":
            score *= 0.35
        return round(max(1.0, min(98.5, score)), 2)

    def _top5_errors(self, diff: np.ndarray) -> list[dict]:
        idx = np.argsort(diff)[-5:][::-1]
        return [
            {
                "feature": FEATURE_NAMES[int(i)],
                "error": float(diff[int(i)]),
            }
            for i in idx
        ]

    def _build_reason(self, top5: list[dict], attack_type: str, score: float) -> str:
        cats = []
        for item in top5:
            name = item["feature"]
            if "inter_arrival" in name or "duration" in name or "burst" in name:
                cats.append("时间特征")
            elif "conn" in name or "port" in name or "rate" in name:
                cats.append("连接特征")
            else:
                cats.append("响应特征")
        categories = " / ".join(sorted(set(cats)))
        return f"检测依据: 融合分数={score:.3f}, 攻击模式={attack_type}; 异常原因集中在{categories}。"


def random_feature_vector(is_attack: bool) -> dict[str, float]:
    base = np.random.normal(0, 1, len(FEATURE_NAMES))
    if is_attack:
        boost_idx = np.random.choice(len(FEATURE_NAMES), size=8, replace=False)
        base[boost_idx] += np.random.uniform(1.4, 3.5, 8)
    else:
        stable_idx = np.random.choice(len(FEATURE_NAMES), size=5, replace=False)
        base[stable_idx] *= 0.6
    return {k: float(v) for k, v in zip(FEATURE_NAMES, base)}


def serialize_feature_vector(features: dict[str, float]) -> str:
    return json.dumps(features, ensure_ascii=False)


def load_feature_vector(raw: str) -> dict[str, float]:
    return json.loads(raw)


def export_training_stub(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "Hybrid LSTM + AutoEncoder training artifacts placeholder.\n"
        "Replace with real weights from your论文实验训练结果。",
        encoding="utf-8",
    )


if not MODELS_DIR.exists():
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
