import asyncio

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .config import STATIC_DIR
from .database import Base, engine
from .routers import admin, auth, dashboard, model_ops, traffic, traffic_mode
from .simulator import traffic_stream_task
from .websocket_manager import ConnectionManager


# 只在需要时创建表，不删除现有表
Base.metadata.create_all(bind=engine)

app = FastAPI(title="LSTM+AE 网络入侵流量监测分析系统")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(traffic.router)
app.include_router(dashboard.router)
app.include_router(admin.router)
app.include_router(model_ops.router)
app.include_router(traffic_mode.router)

manager = ConnectionManager()


@app.on_event("startup")
async def startup_event():
    asyncio.create_task(traffic_stream_task(manager))


@app.websocket("/ws/traffic")
async def ws_traffic(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def home():
    return FileResponse(str(STATIC_DIR / "login.html"))


@app.get("/register")
def register():
    return FileResponse(str(STATIC_DIR / "register.html"))


@app.get("/dashboard")
def dashboard_page():
    return FileResponse(str(STATIC_DIR / "index.html"))
