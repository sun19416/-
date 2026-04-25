from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import admin_user, current_user
from ..logger import write_log
from ..model_pipeline import evaluate_loaded_models, load_artifacts, train_and_save_models
from ..models import User


router = APIRouter(prefix="/api/model", tags=["model"])


@router.get("/status")
def status(_: User = Depends(current_user)):
    artifacts = load_artifacts()
    if not artifacts:
        return {"ready": False, "message": "尚未训练模型，当前使用内置规则推理。"}
    return {
        "ready": True,
        "updated_at": artifacts.updated_at,
        "data_source": getattr(artifacts, "data_source", None) or "unknown",
    }


@router.post("/train")
def train(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    out = train_and_save_models()
    metrics = out["metrics"]
    src = out.get("data_source", "unknown")
    write_log(db, action="MODEL_TRAIN", message=f"Model trained ({src})", username=user.username)
    return {"ok": True, "metrics": metrics, "data_source": src}


@router.get("/evaluate")
def evaluate(_: User = Depends(current_user)):
    artifacts = load_artifacts()
    if not artifacts:
        raise HTTPException(status_code=400, detail="模型尚未训练")
    return evaluate_loaded_models(artifacts)
