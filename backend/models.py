from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship
from datetime import datetime
from .database import Base

class LogEntry(Base):
    __tablename__ = "logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Core Normalized Fields
    host = Column(String, index=True, default="unknown")
    source_type = Column(String, index=True, default="unknown") # e.g., syslog, windows, firewall
    event_id = Column(String, index=True, nullable=True) # e.g., 4625 for windows

    # Standardized Categories
    user = Column(String, index=True, nullable=True)         # User Activity
    app_name = Column(String, index=True, nullable=True)     # Application Data
    severity = Column(String, index=True, default="INFO")    # Errors & Warnings
    security_category = Column(String, index=True, nullable=True) # Security Data
    
    # Execution Context
    pid = Column(String, index=True, nullable=True) # Process ID
    tid = Column(String, index=True, nullable=True) # Thread ID
    action_status = Column(String, index=True, nullable=True) # Success/Failure
    system_metrics = Column(JSON, nullable=True) # CPU, Mem, etc.
    
    # Content
    message = Column(Text) # Human readable summary
    raw_content = Column(Text) # Original log
    
    # Extracted Data
    normalized_data = Column(JSON, nullable=True) # Structured key-values
    
    alerts = relationship("Alert", back_populates="log_entry")

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    
    rule_name = Column(String, index=True)
    severity = Column(String)
    description = Column(String)
    
    # MITRE Mapping
    mitre_tactic = Column(String, nullable=True)
    mitre_id = Column(String, nullable=True)
    
    log_id = Column(Integer, ForeignKey("logs.id"))
    log_entry = relationship("LogEntry", back_populates="alerts")
