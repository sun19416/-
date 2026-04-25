"""流量来源模式：固定使用模拟流量。"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .config import BASE_DIR

logger = logging.getLogger(__name__)

MODE_FILE = BASE_DIR / "traffic_mode.json"
DEFAULT_STATE: dict[str, Any] = {"mode": "simulation", "interface": None}


def get_traffic_mode() -> dict[str, Any]:
    """获取流量模式，固定返回模拟流量模式。"""
    return dict(DEFAULT_STATE)


def set_traffic_mode(mode: str, interface: str | None = None) -> dict[str, Any]:
    """设置流量模式，忽略输入，固定返回模拟流量模式。"""
    return dict(DEFAULT_STATE)
