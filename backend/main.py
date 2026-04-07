from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from .database import engine, Base
from .ingestion.syslog import start_syslog_server
import asyncio

# Create DB tables
Base.metadata.create_all(bind=engine)

from .ws_manager import manager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

app = FastAPI(title="SOC-PULSE", description="Offline Log Analysis Tool")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from .routers.logs import router as logs_router
from .routers.analysis import router as analysis_router
from .routers.streaming import router as streaming_router

app.include_router(logs_router)
app.include_router(analysis_router)
app.include_router(streaming_router, prefix="/realtime")

@app.websocket("/ws/logs")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

app.mount("/", StaticFiles(directory="frontend", html=True), name="static")

@app.on_event("startup")
async def startup_event():
    # Start Syslog Server in background
    asyncio.create_task(start_syslog_server())
    
    # Initialize Search Index
    from .indexing import start_indexer
    asyncio.create_task(start_indexer.initialize_index())
