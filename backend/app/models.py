from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from .database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    password_hash = Column(String(64), nullable=False)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    sessions = relationship("Session", back_populates="user", cascade="all, delete-orphan")


class Session(Base):
    __tablename__ = "sessions"

    token = Column(String(64), primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)

    user = relationship("User", back_populates="sessions")


class TrafficRecord(Base):
    __tablename__ = "traffic_records"

    id = Column(Integer, primary_key=True, index=True)
    ts = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip = Column(String(64), index=True)
    dst_ip = Column(String(64), index=True)
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(16), index=True)
    duration = Column(Float)
    packet_size = Column(Float)
    interval_time = Column(Float)
    rate = Column(Float)
    tcp_flags = Column(String(32))
    is_public_src = Column(Boolean, default=True)
    country = Column(String(64), default="Unknown")
    region = Column(String(64), default=None)
    city = Column(String(64), default=None)
    attack_type = Column(String(64), default="normal", index=True)
    label = Column(String(16), default="normal", index=True)
    risk_level = Column(Integer, default=1)
    confidence = Column(Float, default=0.5)
    anomaly_score = Column(Float, default=0.0)
    threat_score = Column(Float, default=0.0)
    feature_vector = Column(Text, nullable=False)
    reconstruction_top5 = Column(Text, default="[]")
    reason = Column(Text, default="")


class SystemLog(Base):
    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, index=True)
    ts = Column(DateTime, default=datetime.utcnow, index=True)
    level = Column(String(16), default="INFO")
    action = Column(String(64))
    message = Column(Text)
    username = Column(String(50), default="system")
