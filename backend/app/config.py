from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = BASE_DIR / "ids.db"
STATIC_DIR = BASE_DIR / "static"
MODELS_DIR = BASE_DIR / "models"
# MaxMind GeoLite2-Country（.mmdb）；可用环境变量 GEOIP_COUNTRY_MMDB 覆盖路径。
GEOIP_COUNTRY_MMDB = DATA_DIR / "GeoLite2-Country.mmdb"
# MaxMind GeoLite2-City（.mmdb）；可用环境变量 GEOIP_CITY_MMDB 覆盖路径。
GEOIP_CITY_MMDB = DATA_DIR / "GeoLite2-City.mmdb"
# 与 backend 同级的数据集目录（项目根下的 CIC-IDS-2018/）
CIC_DATASET_DIR = BASE_DIR.parent / "CIC-IDS-2018"

SESSION_TIMEOUT_MINUTES = 30
MAX_FAILED_ATTEMPTS = 1000
FAILED_WINDOW_MINUTES = 10
LOCK_MINUTES = 0

FUSION_ALPHA = 0.55
STREAM_INTERVAL_SECONDS = 1.0

# 网卡抓包：在融合判异阈值上乘以该系数（仅抓包模式，与训练阈值独立）。
CAPTURE_FUSION_THRESHOLD_MULT = 1.52
# 抓包时在 FUSION_ALPHA 上增加的自编码器权重（上限 0.88）。
CAPTURE_FUSION_ALPHA_EXTRA = 0.12
# 未加载训练模型时，抓包融合阈值再乘以此系数，减轻无模型场景下的误报。
CAPTURE_FUSION_NO_ARTIFACTS_MULT = 1.22
