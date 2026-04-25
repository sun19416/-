from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import current_user
from ..logger import write_log
from ..models import Session as UserSession
from ..models import User
from ..schemas import LoginIn, LoginOut, RegisterIn, UserOut, ChangePasswordIn
from ..security import (
    clear_failed_attempts,
    create_session,
    create_user,
    is_user_locked,
    record_failed_attempt,
    update_user_password,
    verify_password,
)


router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register", response_model=UserOut)
def register(payload: RegisterIn, db: Session = Depends(get_db)):
    exists = db.query(User).filter(User.username == payload.username).first()
    if exists:
        raise HTTPException(status_code=400, detail="Username already exists")
    is_admin = db.query(User).count() == 0
    user = create_user(db, payload.username, payload.password, is_admin=is_admin)
    write_log(db, action="REGISTER", message="New user registered", username=user.username)
    return user


@router.post("/login", response_model=LoginOut)
def login(payload: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).first()
    if not user:
        record_failed_attempt(db, payload.username)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    locked, remain = is_user_locked(payload.username)
    if locked:
        raise HTTPException(status_code=429, detail=f"Account locked, retry in {remain}s")

    if not verify_password(payload.password, user.password_hash):
        record_failed_attempt(db, payload.username)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    clear_failed_attempts(payload.username)
    session = create_session(db, user.id)
    write_log(db, action="LOGIN", message="User login success", username=user.username)
    return LoginOut(token=session.token, expires_at=session.expires_at, username=user.username, is_admin=user.is_admin)


@router.post("/logout")
def logout(user: User = Depends(current_user), db: Session = Depends(get_db)):
    session = db.query(UserSession).filter(UserSession.user_id == user.id).order_by(UserSession.created_at.desc()).first()
    if session:
        db.delete(session)
        db.commit()
    write_log(db, action="LOGOUT", message="User logout", username=user.username)
    return {"ok": True}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user


@router.post("/change-password")
def change_password(payload: ChangePasswordIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not verify_password(payload.old_password, user.password_hash):
        raise HTTPException(status_code=400, detail="旧密码错误")
    if payload.old_password == payload.new_password:
        raise HTTPException(status_code=400, detail="新密码不能与旧密码相同")
    update_user_password(db, user, payload.new_password)
    write_log(db, action="CHANGE_PASSWORD", message="User changed password", username=user.username)
    return {"ok": True, "message": "密码修改成功"}
