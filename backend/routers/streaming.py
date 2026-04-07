from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from typing import List

router = APIRouter()

# WebSocket logic moved to main.py to resolve routing conflicts with static mount

from pydantic import BaseModel

class LogBroadcast(BaseModel):
    id: int
    timestamp: str
    host: str
    source_type: str
    severity: str
    message: str
    normalized_data: dict = {}

@router.post("/broadcast")
async def broadcast_log(log: LogBroadcast):
    from ..ws_manager import manager
    await manager.broadcast({
        "type": "log",
        "data": log.dict()
    })
    return {"status": "broadcasted"}
