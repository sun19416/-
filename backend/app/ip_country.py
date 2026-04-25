"""源 IP 国家和城市：MaxMind GeoLite2 解析；无私网/无库时退回 PrivateNet / PublicUnresolved。"""

from __future__ import annotations

import ipaddress
import logging
import os
import threading
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

_reader = None
_reader_failed = False
_reader_lock = threading.Lock()
_logged_missing_db = False

_city_reader = None
_city_reader_failed = False
_city_reader_lock = threading.Lock()
_logged_missing_city_db = False


def _mmdb_path() -> Path | None:
    from .config import GEOIP_COUNTRY_MMDB

    override = os.environ.get("GEOIP_COUNTRY_MMDB", "").strip()
    p = Path(override) if override else Path(GEOIP_COUNTRY_MMDB)
    if p.is_file():
        return p
    return None


def _city_mmdb_path() -> Path | None:
    from .config import GEOIP_CITY_MMDB

    # 首先尝试使用临时目录中的文件（优先级最高）
    temp_path = Path(r"C:\Users\17445\AppData\Local\Temp\GeoLite2-City.mmdb")
    if temp_path.is_file():
        # 额外检查文件是否可以访问
        try:
            with open(temp_path, 'rb') as f:
                logger.info(f"使用临时目录中的 GeoIP City 数据库路径: {temp_path}")
                return temp_path
        except Exception as e:
            logger.warning(f"无法访问临时目录中的 GeoIP City 数据库: {e}")
    else:
        logger.info(f"临时目录中的 GeoIP City 数据库路径不存在: {temp_path}")
    
    # 然后尝试使用环境变量
    override = os.environ.get("GEOIP_CITY_MMDB", "").strip()
    if override:
        p = Path(override)
        if p.is_file():
            # 额外检查文件是否可以访问
            try:
                with open(p, 'rb') as f:
                    logger.info(f"使用环境变量中的 GeoIP City 数据库路径: {p}")
                    return p
            except Exception as e:
                logger.warning(f"无法访问环境变量中的 GeoIP City 数据库: {e}")
        else:
            logger.info(f"环境变量中的 GeoIP City 数据库路径不存在: {p}")
    
    # 最后尝试使用配置文件中的路径
    p = Path(GEOIP_CITY_MMDB)
    if p.is_file():
        # 额外检查文件是否可以访问
        try:
            with open(p, 'rb') as f:
                logger.info(f"使用配置文件中的 GeoIP City 数据库路径: {p}")
                return p
        except Exception as e:
            logger.warning(f"无法访问配置文件中的 GeoIP City 数据库: {e}")
    else:
        logger.info(f"配置文件中的 GeoIP City 数据库路径不存在: {p}")
    
    return None


def _open_reader():
    global _reader_failed, _logged_missing_db
    path = _mmdb_path()
    if not path:
        if not _logged_missing_db:
            from .config import GEOIP_COUNTRY_MMDB

            logger.info(
                "GeoIP 未配置：未找到 %s。公网源将存为 PublicUnresolved；" 
                "可将 GeoLite2-Country.mmdb 放到该路径，或设置环境变量 GEOIP_COUNTRY_MMDB；" 
                "亦可运行 backend/scripts/download_geolite_country.py（需 MAXMIND_LICENSE_KEY）。",
                GEOIP_COUNTRY_MMDB,
            )
            _logged_missing_db = True
        return None
    try:
        import geoip2.database
    except ImportError:
        logger.warning("未安装 geoip2，无法按源 IP 解析国家。请执行: pip install geoip2")
        _reader_failed = True
        return None
    try:
        return geoip2.database.Reader(str(path))
    except Exception as e:
        logger.warning("打开 GeoIP 数据库失败: %s", e)
        _reader_failed = True
        return None


def _open_city_reader():
    global _city_reader_failed, _logged_missing_city_db
    path = _city_mmdb_path()
    if not path:
        if not _logged_missing_city_db:
            from .config import GEOIP_CITY_MMDB

            logger.info(
                "GeoIP City 未配置：未找到 %s。将仅解析国家信息；" 
                "可将 GeoLite2-City.mmdb 放到该路径，或设置环境变量 GEOIP_CITY_MMDB。",
                GEOIP_CITY_MMDB,
            )
            _logged_missing_city_db = True
        return None
    try:
        import geoip2.database
    except ImportError:
        logger.warning("未安装 geoip2，无法按源 IP 解析城市。请执行: pip install geoip2")
        _city_reader_failed = True
        return None
    try:
        # 使用绝对路径的字符串形式，确保 geoip2 库能够正确处理路径
        absolute_path = str(path.resolve())
        return geoip2.database.Reader(absolute_path)
    except Exception as e:
        logger.warning("打开 GeoIP City 数据库失败: %s", e)
        logger.warning("尝试打开的路径: %s", str(path.resolve()))
        _city_reader_failed = True
        return None


def _get_reader():
    global _reader, _reader_failed
    if _reader is not None:
        return _reader
    if _reader_failed:
        return None
    with _reader_lock:
        if _reader is None and not _reader_failed:
            opened = _open_reader()
            if opened is not None:
                _reader = opened
    return _reader


def _get_city_reader():
    global _city_reader, _city_reader_failed
    if _city_reader is not None:
        return _city_reader
    if _city_reader_failed:
        return None
    with _city_reader_lock:
        if _city_reader is None and not _city_reader_failed:
            opened = _open_city_reader()
            if opened is not None:
                _city_reader = opened
    return _city_reader


@lru_cache(maxsize=32768)
def _geo_iso_cached_impl(ip_str: str) -> str | None:
    import geoip2.errors

    r = _get_reader()
    if r is None:
        return None
    try:
        resp = r.country(ip_str)
        iso = (resp.country.iso_code or "").strip().upper()
        if len(iso) == 2 and iso.isalpha():
            return iso
    except geoip2.errors.AddressNotFoundError:
        return None
    except (ValueError, OSError):
        return None
    except Exception:
        return None
    return None


@lru_cache(maxsize=32768)
def _geo_city_cached_impl(ip_str: str) -> tuple[str | None, str | None, str | None]:
    import geoip2.errors

    r = _get_city_reader()
    if r is None:
        return None, None, None
    try:
        resp = r.city(ip_str)
        country = (resp.country.iso_code or "").strip().upper()
        city = (resp.city.name or "").strip()
        subdivision = ""
        if resp.subdivisions and len(resp.subdivisions) > 0:
            subdivision = (resp.subdivisions[0].name or "").strip()
        return country, subdivision, city
    except geoip2.errors.AddressNotFoundError:
        return None, None, None
    except (ValueError, OSError):
        return None, None, None
    except Exception:
        return None, None, None


def _country_iso_for_public(ip_str: str) -> str | None:
    # 首先尝试使用国家库
    if _get_reader() is not None:
        result = _geo_iso_cached_impl(ip_str)
        if result:
            return result
    # 如果国家库不可用或解析失败，尝试使用城市库获取国家信息
    country, _, _ = _city_info_for_public(ip_str)
    return country


def _city_info_for_public(ip_str: str) -> tuple[str | None, str | None, str | None]:
    return _geo_city_cached_impl(ip_str)


def public_and_country_label(src_ip: str) -> tuple[bool, str]:
    """
    返回 (是否公网源, 国家/地区标识)。
    公网且已配置 GeoLite2：存 ISO3166-1 alpha-2（如 CN、US），前端用 Intl 显示中文国名。
    无私网/无库/解析失败：PrivateNet 或 PublicUnresolved。
    """
    s = (src_ip or "").strip()
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return True, "PublicUnresolved"
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return False, "PrivateNet"
    if ip.version == 4 and ip.is_reserved:
        return False, "PrivateNet"
    if ip.is_multicast:
        return False, "PrivateNet"
    iso = _country_iso_for_public(s)
    if iso:
        return True, iso
    return True, "PublicUnresolved"


def public_and_location_info(src_ip: str) -> tuple[bool, str, str | None, str | None]:
    """
    返回 (是否公网源, 国家代码, 地区, 城市)。
    公网且已配置 GeoLite2-City：返回国家代码、地区和城市。
    公网但只有国家库：返回国家代码，地区和城市为 None。
    无私网/无库/解析失败：返回 PrivateNet 或 PublicUnresolved，地区和城市为 None。
    """
    s = (src_ip or "").strip()
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return True, "PublicUnresolved", None, None
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return False, "PrivateNet", None, None
    if ip.version == 4 and ip.is_reserved:
        return False, "PrivateNet", None, None
    if ip.is_multicast:
        return False, "PrivateNet", None, None
    
    # 尝试获取城市级信息
    country, subdivision, city = _city_info_for_public(s)
    if country:
        return True, country, subdivision, city
    
    # 回退到国家级信息
    iso = _country_iso_for_public(s)
    if iso:
        return True, iso, None, None
    
    return True, "PublicUnresolved", None, None
