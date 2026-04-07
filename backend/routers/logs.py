from fastapi import APIRouter, Depends, UploadFile, File, HTTPException
from sqlalchemy.orm import Session
from typing import List
import shutil
import os
from ..database import get_db
from .. import models, schemas
from ..detection import detection_engine
from ..ingestion import application, security, audit, network, access, error, database, backup

router = APIRouter(
    prefix="/logs",
    tags=["logs"]
)

@router.post("/ingest", response_model=schemas.LogEntry)
async def ingest_log(log_in: schemas.LogEntryCreate, db: Session = Depends(get_db)):
    # 1. Normalize (even if pre-structured, ensure consistency)
    # Convert Pydantic model to dict
    log_dict = log_in.dict()
    
    # 2. Save
    log_entry = models.LogEntry(**log_dict)
    log_entry.raw_content = str(log_dict) # Keep copy
    
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)
    
    # 3. Analyze
    detected_alerts = detection_engine.analyze(log_entry.message)
    for alert_info in detected_alerts:
        alert = models.Alert(
            rule_name=alert_info['rule_name'],
            severity=alert_info['severity'],
            description=alert_info['description'],
            mitre_tactic=alert_info.get('mitre_tactic'),
            mitre_id=alert_info.get('mitre_id'),
            log_id=log_entry.id
        )
        db.add(alert)
    db.commit()
    
    return log_entry

@router.post("/upload", response_model=schemas.AnalysisResult)
async def upload_log_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        content = await file.read()
        lines = content.decode('utf-8').splitlines()
        
        alerts_count = 0
        total_logs = len(lines)
        
        for line in lines:
            if not line.strip():
                continue
                
            # Create log entry
            log_entry = models.LogEntry(
                source_type="generic",
                message=line,
                raw_content=line
            )
            db.add(log_entry)
            db.commit() # Commit to get ID
            db.refresh(log_entry)
            
            # Analyze
            detected_alerts = detection_engine.analyze(line)
            for alert_info in detected_alerts:
                alert = models.Alert(
                    rule_name=alert_info['rule_name'],
                    severity=alert_info['severity'],
                    description=alert_info['description'],
                    mitre_tactic=alert_info.get('mitre_tactic'),
                    mitre_id=alert_info.get('mitre_id'),
                    log_id=log_entry.id
                )
                db.add(alert)
                alerts_count += 1
        
        db.commit()
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} lines from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/", response_model=List[schemas.LogEntry])
def read_logs(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    logs = db.query(models.LogEntry).order_by(models.LogEntry.timestamp.desc()).offset(skip).limit(limit).all()
    return logs

@router.get("/search", response_model=List[schemas.LogEntry])
def search_logs(q: str, db: Session = Depends(get_db)):
    logs = db.query(models.LogEntry).filter(models.LogEntry.message.contains(q)).order_by(models.LogEntry.timestamp.desc()).limit(100).all()
    return logs

@router.delete("/purge", response_model=dict)
def purge_logs(db: Session = Depends(get_db)):
    """Delete all logs and alerts from the database"""
    try:
        # Delete alerts first due to foreign key constraint
        db.query(models.Alert).delete()
        db.query(models.LogEntry).delete()
        db.commit()
        return {"message": "All logs and alerts have been purged."}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))

# Helper function to process parsed logs
def process_parsed_logs(parsed_logs: List[dict], db: Session) -> tuple:
    """Process parsed logs and return (total_logs, alerts_count)"""
    alerts_count = 0
    total_logs = len(parsed_logs)
    
    for log_data in parsed_logs:
        # Create log entry
        log_entry = models.LogEntry(**log_data)
        db.add(log_entry)
        db.commit()
        db.refresh(log_entry)
        
        # Analyze for threats
        detected_alerts = detection_engine.analyze(log_data['message'])
        for alert_info in detected_alerts:
            alert = models.Alert(
                rule_name=alert_info['rule_name'],
                severity=alert_info['severity'],
                description=alert_info['description'],
                mitre_tactic=alert_info.get('mitre_tactic'),
                mitre_id=alert_info.get('mitre_id'),
                log_id=log_entry.id
            )
            db.add(alert)
            alerts_count += 1
    
    db.commit()
    return total_logs, alerts_count

# Application Logs
@router.post("/upload/application", response_model=schemas.AnalysisResult)
async def upload_application_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse application logs (JSON, structured text)"""
    try:
        content = await file.read()
        parsed_logs = application.parse_application_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} application log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Security Logs
@router.post("/upload/security", response_model=schemas.AnalysisResult)
async def upload_security_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse security logs (antivirus, IDS/IPS)"""
    try:
        content = await file.read()
        parsed_logs = security.parse_security_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} security log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Audit Logs
@router.post("/upload/audit", response_model=schemas.AnalysisResult)
async def upload_audit_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse audit logs (admin actions, compliance)"""
    try:
        content = await file.read()
        parsed_logs = audit.parse_audit_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} audit log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Network Logs
@router.post("/upload/network", response_model=schemas.AnalysisResult)
async def upload_network_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse network device logs (firewall, router, switch)"""
    try:
        content = await file.read()
        parsed_logs = network.parse_network_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} network log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Access Logs
@router.post("/upload/access", response_model=schemas.AnalysisResult)
async def upload_access_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse access logs (authentication, file access)"""
    try:
        content = await file.read()
        parsed_logs = access.parse_access_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} access log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Error Logs
@router.post("/upload/error", response_model=schemas.AnalysisResult)
async def upload_error_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse error logs (stack traces, exceptions)"""
    try:
        content = await file.read()
        parsed_logs = error.parse_error_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} error log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Database Logs
@router.post("/upload/database", response_model=schemas.AnalysisResult)
async def upload_database_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse database logs (queries, transactions)"""
    try:
        content = await file.read()
        parsed_logs = database.parse_database_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} database log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Backup Logs
@router.post("/upload/backup", response_model=schemas.AnalysisResult)
async def upload_backup_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse backup logs (job status, restore operations)"""
    try:
        content = await file.read()
        parsed_logs = backup.parse_backup_log(content, file.filename)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} backup log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Windows Event Logs
from ..ingestion import windows
@router.post("/upload/windows_event", response_model=schemas.AnalysisResult)
async def upload_windows_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Upload and parse Windows Event Logs (XML exported from Event Viewer)"""
    try:
        content = await file.read()
        parsed_logs = windows.parse_windows_xml(content)
        total_logs, alerts_count = process_parsed_logs(parsed_logs, db)
        
        return {
            "total_logs": total_logs,
            "alerts_generated": alerts_count,
            "details": [f"Processed {total_logs} Windows Event log entries from {file.filename}"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Filter by source type
@router.get("/by-source/{source_type:path}", response_model=List[schemas.LogEntry])
def get_logs_by_source(source_type: str, skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """Retrieve logs filtered by source type"""
    # Use ilike for case-insensitive matching and handle potential slashes
    logs = db.query(models.LogEntry).filter(
        models.LogEntry.source_type.ilike(source_type)
    ).order_by(models.LogEntry.timestamp.desc()).offset(skip).limit(limit).all()
    return logs
