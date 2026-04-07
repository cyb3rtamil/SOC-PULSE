from pydantic import BaseModel
from typing import Optional, Any, Dict
from datetime import datetime

class LogEntryBase(BaseModel):
    timestamp: Optional[datetime] = None
    host: Optional[str] = "unknown"
    source_type: Optional[str] = "unknown"
    event_id: Optional[str] = None
    
    user: Optional[str] = None
    app_name: Optional[str] = None
    severity: Optional[str] = "INFO"
    security_category: Optional[str] = None
    
    message: str
    normalized_data: Optional[Dict[str, Any]] = None
    
    # Context
    pid: Optional[str] = None
    tid: Optional[str] = None
    action_status: Optional[str] = None

class LogEntryCreate(LogEntryBase):
    pass

class LogEntry(LogEntryBase):
    id: int
    raw_content: Optional[str] = None
    
    class Config:
        orm_mode = True

class AlertBase(BaseModel):
    rule_name: str
    severity: str
    description: str
    mitre_tactic: Optional[str] = None
    mitre_id: Optional[str] = None

class Alert(AlertBase):
    id: int
    timestamp: datetime
    log_id: int
    
    class Config:
        orm_mode = True

class AnalysisResult(BaseModel):
    total_logs: int
    alerts_generated: int
    details: list[str]
