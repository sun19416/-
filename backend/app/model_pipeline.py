import logging
import pickle
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

from .cic_loader import cic_dataset_available, load_cic_training_arrays
from .config import FUSION_ALPHA, MODELS_DIR
from .feature_config import ATTACK_TYPES, FEATURE_NAMES

logger = logging.getLogger(__name__)


WINDOW_SIZE = 5
TEMPORAL_INDEXES = [0, 3, 7, 8, 9, 10, 11, 12, 20, 33, 34, 38]
TYPE_TO_ID = {name: i for i, name in enumerate(ATTACK_TYPES)}
ID_TO_TYPE = {i: name for name, i in TYPE_TO_ID.items()}

OLD_TYPE_MAPPING = {
    0: "normal",
    1: "dos",
    2: "brute_force",
    3: "data_exfiltration",
    4: "botnet",
    5: "port_scan",
}


@dataclass
class Artifacts:
    scaler: StandardScaler
    autoencoder: MLPRegressor
    lstm_proxy: RandomForestClassifier
    attack_classifier: RandomForestClassifier
    ae_threshold: float
    fusion_threshold: float
    updated_at: str
    data_source: str | None = None


def _make_attack_sample(attack_type: str) -> np.ndarray:
    x = np.random.normal(0, 1, len(FEATURE_NAMES))
    if attack_type == "dos":
        x[3] += np.random.uniform(2.2, 4.0)
        x[7] += np.random.uniform(1.8, 3.2)
    elif attack_type == "port_scan":
        x[20] += np.random.uniform(2.0, 3.5)
        x[34] += np.random.uniform(1.6, 3.0)
    elif attack_type == "brute_force":
        x[33] += np.random.uniform(1.8, 3.2)
        x[36] += np.random.uniform(1.6, 2.8)
    elif attack_type == "data_exfiltration":
        x[1] += np.random.uniform(2.2, 4.0)
        x[38] += np.random.uniform(1.6, 3.2)
    elif attack_type == "botnet":
        idx = np.random.choice(len(FEATURE_NAMES), size=10, replace=False)
        x[idx] += np.random.uniform(1.4, 3.0, size=10)
    return x


def generate_dataset(n: int = 14000) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    x = np.zeros((n, len(FEATURE_NAMES)), dtype=float)
    y_bin = np.zeros(n, dtype=int)
    y_type = np.zeros(n, dtype=int)
    attack_types = ATTACK_TYPES[1:]
    for i in range(n):
        if np.random.rand() < 0.32:
            attack = np.random.choice(attack_types)
            x[i] = _make_attack_sample(attack)
            y_bin[i] = 1
            y_type[i] = TYPE_TO_ID[attack]
        else:
            x[i] = np.random.normal(0, 1, len(FEATURE_NAMES))
            y_type[i] = TYPE_TO_ID["normal"]
    return x, y_bin, y_type


def _window_features(xs: np.ndarray, window_size: int = WINDOW_SIZE) -> np.ndarray:
    if len(xs) < window_size:
        pad = np.repeat(xs[-1][None, :], window_size - len(xs), axis=0)
        seq = np.vstack([xs, pad])
        return seq[:, TEMPORAL_INDEXES].reshape(1, -1)
    feats = []
    for i in range(window_size - 1, len(xs)):
        seq = xs[i - window_size + 1 : i + 1, :]
        feats.append(seq[:, TEMPORAL_INDEXES].reshape(-1))
    return np.array(feats)


def train_and_save_models() -> dict:
    data_source = "synthetic"
    if cic_dataset_available():
        try:
            x, y_bin, y_type = load_cic_training_arrays(max_total_rows=120_000, max_rows_per_file=25_000)
            data_source = "cic-ids-2018"
            logger.info("使用 CIC-IDS-2018 数据集训练，样本数=%s", len(x))
        except Exception as e:
            logger.warning("CIC 数据加载失败，回退模拟数据: %s", e)
            x, y_bin, y_type = generate_dataset()
    else:
        x, y_bin, y_type = generate_dataset()

    stratify = y_bin if np.unique(y_bin).size > 1 and np.bincount(y_bin, minlength=2).min() >= 2 else None
    x_train, x_test, y_bin_train, y_bin_test, y_type_train, y_type_test = train_test_split(
        x, y_bin, y_type, test_size=0.25, random_state=42, stratify=stratify
    )

    scaler = StandardScaler()
    xs_train = scaler.fit_transform(x_train)
    xs_test = scaler.transform(x_test)

    ae = MLPRegressor(hidden_layer_sizes=(96, 48, 96), max_iter=160, random_state=42)
    ae.fit(xs_train, xs_train)
    recon_train = ae.predict(xs_train)
    recon_test = ae.predict(xs_test)
    ae_err_train = np.mean(np.abs(xs_train - recon_train), axis=1)
    ae_err_test = np.mean(np.abs(xs_test - recon_test), axis=1)

    lstm_train_x = _window_features(xs_train)
    lstm_test_x = _window_features(xs_test)
    y_bin_train_w = y_bin_train[WINDOW_SIZE - 1 :]
    y_bin_test_w = y_bin_test[WINDOW_SIZE - 1 :]
    lstm_proxy = RandomForestClassifier(n_estimators=140, random_state=42, class_weight="balanced")
    lstm_proxy.fit(lstm_train_x, y_bin_train_w)
    lstm_score_test = lstm_proxy.predict_proba(lstm_test_x)[:, 1]

    fusion_test = float(FUSION_ALPHA) * ae_err_test[WINDOW_SIZE - 1 :] + (
        1.0 - float(FUSION_ALPHA)
    ) * lstm_score_test
    ae_threshold = float(np.quantile(ae_err_train[y_bin_train == 0], 0.93))
    fusion_threshold = float(np.quantile(fusion_test[y_bin_test_w == 0], 0.93))
    pred_bin = (fusion_test >= fusion_threshold).astype(int)

    attack_classifier = RandomForestClassifier(n_estimators=160, random_state=42, class_weight="balanced")
    attack_classifier.fit(xs_train, y_type_train)

    model_dir = Path(MODELS_DIR)
    model_dir.mkdir(parents=True, exist_ok=True)
    with (model_dir / "scaler.pkl").open("wb") as f:
        pickle.dump(scaler, f)
    with (model_dir / "autoencoder.pkl").open("wb") as f:
        pickle.dump(ae, f)
    with (model_dir / "lstm_proxy.pkl").open("wb") as f:
        pickle.dump(lstm_proxy, f)
    with (model_dir / "attack_classifier.pkl").open("wb") as f:
        pickle.dump(attack_classifier, f)
    with (model_dir / "meta.pkl").open("wb") as f:
        pickle.dump(
            {
                "ae_threshold": ae_threshold,
                "fusion_threshold": fusion_threshold,
                "updated_at": datetime.utcnow().isoformat(),
                "window_size": WINDOW_SIZE,
                "temporal_indexes": TEMPORAL_INDEXES,
                "data_source": data_source,
            },
            f,
        )

    metrics = evaluate_with_arrays(
        y_bin_test_w,
        pred_bin,
        fusion_test,
        y_type_test[WINDOW_SIZE - 1 :],
        attack_classifier.predict(xs_test[WINDOW_SIZE - 1 :]),
    )
    return {"metrics": metrics, "data_source": data_source}


def load_artifacts() -> Artifacts | None:
    model_dir = Path(MODELS_DIR)
    paths = [
        model_dir / "scaler.pkl",
        model_dir / "autoencoder.pkl",
        model_dir / "lstm_proxy.pkl",
        model_dir / "attack_classifier.pkl",
        model_dir / "meta.pkl",
    ]
    if not all(p.exists() for p in paths):
        return None
    with paths[0].open("rb") as f:
        scaler = pickle.load(f)
    with paths[1].open("rb") as f:
        autoencoder = pickle.load(f)
    with paths[2].open("rb") as f:
        lstm_proxy = pickle.load(f)
    with paths[3].open("rb") as f:
        attack_classifier = pickle.load(f)
    with paths[4].open("rb") as f:
        meta = pickle.load(f)
    return Artifacts(
        scaler=scaler,
        autoencoder=autoencoder,
        lstm_proxy=lstm_proxy,
        attack_classifier=attack_classifier,
        ae_threshold=float(meta["ae_threshold"]),
        fusion_threshold=float(meta["fusion_threshold"]),
        updated_at=meta["updated_at"],
        data_source=meta.get("data_source"),
    )


def evaluate_loaded_models(artifacts: Artifacts) -> dict:
    x, y_bin, y_type = generate_dataset(5000)
    xs = artifacts.scaler.transform(x)
    recon = artifacts.autoencoder.predict(xs)
    ae_err = np.mean(np.abs(xs - recon), axis=1)
    lstm_x = _window_features(xs)
    y_bin_w = y_bin[WINDOW_SIZE - 1 :]
    y_type_w = y_type[WINDOW_SIZE - 1 :]
    lstm_score = artifacts.lstm_proxy.predict_proba(lstm_x)[:, 1]
    fusion = float(FUSION_ALPHA) * ae_err[WINDOW_SIZE - 1 :] + (1.0 - float(FUSION_ALPHA)) * lstm_score
    pred_bin = (fusion >= artifacts.fusion_threshold).astype(int)
    pred_type = artifacts.attack_classifier.predict(xs[WINDOW_SIZE - 1 :])
    result = evaluate_with_arrays(y_bin_w, pred_bin, fusion, y_type_w, pred_type)
    result["updated_at"] = artifacts.updated_at
    return result


def evaluate_with_arrays(y_true_bin, pred_bin, score_bin, y_true_type, pred_type) -> dict:
    cm = confusion_matrix(y_true_bin, pred_bin, labels=[0, 1]).tolist()
    type_labels = list(range(len(ATTACK_TYPES)))
    type_cm = confusion_matrix(y_true_type, pred_type, labels=type_labels).tolist()
    return {
        "binary": {
            "accuracy": round(float(accuracy_score(y_true_bin, pred_bin)), 4),
            "precision": round(float(precision_score(y_true_bin, pred_bin, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true_bin, pred_bin, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true_bin, pred_bin, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_true_bin, score_bin)), 4),
            "confusion_matrix": cm,
        },
        "multiclass": {
            "accuracy": round(float(accuracy_score(y_true_type, pred_type)), 4),
            "f1_macro": round(float(f1_score(y_true_type, pred_type, average="macro", zero_division=0)), 4),
            "labels": ATTACK_TYPES,
            "confusion_matrix": type_cm,
        },
    }
