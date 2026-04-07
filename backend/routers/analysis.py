from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import List
from ..database import get_db
from .. import models, schemas

router = APIRouter(
    prefix="/alerts",
    tags=["alerts"]
)

@router.get("/", response_model=List[schemas.Alert])
def read_alerts(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    alerts = db.query(models.Alert).order_by(models.Alert.timestamp.desc()).offset(skip).limit(limit).all()
    return alerts

@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    total_logs = db.query(models.LogEntry).count()
    total_alerts = db.query(models.Alert).count()
    
    # Simple aggregation by severity
    high_sev = db.query(models.Alert).filter(models.Alert.severity == "High").count()
    medium_sev = db.query(models.Alert).filter(models.Alert.severity == "Medium").count()
    low_sev = db.query(models.Alert).filter(models.Alert.severity == "Low").count()
    
    return {
        "total_logs": total_logs,
        "total_alerts": total_alerts,
        "severity_breakdown": {
            "High": high_sev,
            "Medium": medium_sev,
            "Low": low_sev
        }
    }
