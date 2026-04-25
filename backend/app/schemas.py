from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=6, max_length=128)


class ChangePasswordIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=6, max_length=128)


class LoginIn(BaseModel):
    username: str
    password: str


class LoginOut(BaseModel):
    token: str
    expires_at: datetime
    username: str
    is_admin: bool


class UserOut(BaseModel):
    id: int
    username: str
    is_admin: bool
    created_at: datetime

    class Config:
        from_attributes = True


class TrafficOut(BaseModel):
    id: int
    ts: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    attack_type: str
    label: str
    risk_level: int
    confidence: float
    anomaly_score: float
    threat_score: float
    country: str
    region: str | None
    city: str | None

    class Config:
        from_attributes = True


class TrafficDetailOut(BaseModel):
    id: int
    meta: dict[str, Any]
    feature_vector: dict[str, float]
    reconstruction_top5: list[dict[str, Any]]
    reason: str
    evidence: dict[str, Any]


class UpdateUserAdminIn(BaseModel):
    user_id: int
    is_admin: bool


class DeleteUserIn(BaseModel):
    user_id: int
