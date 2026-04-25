from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import admin_user, current_user
from ..live_capture import list_capture_interfaces
from ..logger import write_log
from ..models import User
from ..traffic_mode_store import get_traffic_mode, set_traffic_mode

router = APIRouter(prefix="/api/traffic", tags=["traffic-mode"])


class TrafficModeBody(BaseModel):
    mode: Literal["simulation", "capture"] = Field(description="simulation=模拟流量, capture=网卡抓包")
    interface: str | None = Field(default=None, description="抓包网卡名，默认可由系统选择；见 GET /interfaces")


@router.get("/mode")
def get_mode(_: User = Depends(current_user)):
    st = get_traffic_mode()
    return {"mode": st["mode"], "interface": st.get("interface")}


@router.get("/interfaces")
def list_interfaces(_: User = Depends(current_user)):
    return {"interfaces": list_capture_interfaces()}


@router.post("/mode")
def post_mode(
    body: TrafficModeBody,
    user: User = Depends(admin_user),
    db: Session = Depends(get_db),
):
    st = set_traffic_mode(body.mode, body.interface)
    write_log(
        db,
        action="TRAFFIC_MODE",
        message=f"mode={st['mode']} iface={st.get('interface')}",
        username=user.username,
    )
    return {"ok": True, **st}
