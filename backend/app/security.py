import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session as DBSession

from .config import FAILED_WINDOW_MINUTES, LOCK_MINUTES, MAX_FAILED_ATTEMPTS, SESSION_TIMEOUT_MINUTES
from .models import Session, SystemLog, User


FAILED_CACHE: dict[str, list[datetime]] = {}
LOCKED_UNTIL: dict[str, datetime] = {}


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def create_user(db: DBSession, username: str, password: str, is_admin: bool = False) -> User:
    user = User(username=username, password_hash=sha256_hex(password), is_admin=is_admin)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def verify_password(password: str, password_hash: str) -> bool:
    return sha256_hex(password) == password_hash


def create_session(db: DBSession, user_id: int) -> Session:
    token = secrets.token_hex(32)
    now = datetime.utcnow()
    session = Session(token=token, user_id=user_id, created_at=now, expires_at=now + timedelta(minutes=SESSION_TIMEOUT_MINUTES))
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


def get_valid_session(db: DBSession, token: str) -> Optional[Session]:
    session = db.query(Session).filter(Session.token == token).first()
    if not session:
        return None
    if session.expires_at < datetime.utcnow():
        db.delete(session)
        db.commit()
        return None
    return session


def refresh_session(db: DBSession, session: Session) -> Session:
    session.expires_at = datetime.utcnow() + timedelta(minutes=SESSION_TIMEOUT_MINUTES)
    db.commit()
    db.refresh(session)
    return session


def record_failed_attempt(db: DBSession, username: str) -> None:
    now = datetime.utcnow()
    window_start = now - timedelta(minutes=FAILED_WINDOW_MINUTES)
    values = [t for t in FAILED_CACHE.get(username, []) if t >= window_start]
    values.append(now)
    FAILED_CACHE[username] = values
    if len(values) >= MAX_FAILED_ATTEMPTS:
        LOCKED_UNTIL[username] = now + timedelta(minutes=LOCK_MINUTES)
    db.add(SystemLog(level="WARN", action="LOGIN_FAILED", message="Login failed", username=username))
    db.commit()


def clear_failed_attempts(username: str) -> None:
    FAILED_CACHE.pop(username, None)
    LOCKED_UNTIL.pop(username, None)


def is_user_locked(username: str) -> tuple[bool, int]:
    until = LOCKED_UNTIL.get(username)
    if not until:
        return False, 0
    if until <= datetime.utcnow():
        LOCKED_UNTIL.pop(username, None)
        return False, 0
    remain = int((until - datetime.utcnow()).total_seconds())
    return True, remain


def update_user_password(db: DBSession, user: User, new_password: str) -> bool:
    user.password_hash = sha256_hex(new_password)
    db.commit()
    db.refresh(user)
    return True
