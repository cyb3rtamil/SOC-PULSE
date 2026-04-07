import asyncio
from typing import Any
from ..database import SessionLocal
from ..models import LogEntry
from ..normalization import normalize_log
from ..detection import detection_engine
from .. import models

from ..ws_manager import manager
import json

class SyslogProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        message = data.decode()
        # Process in a separate task to avoid blocking the loop
        asyncio.create_task(self.process_log(message, addr))

    async def process_log(self, raw_message: str, addr: Any):
        db = SessionLocal()
        try:
            # Normalize
            log_data = normalize_log(raw_message, source_type="syslog")
            if log_data['host'] == 'unknown':
               log_data['host'] = addr[0]
            
            # Save Log
            log_entry = models.LogEntry(**log_data)
            db.add(log_entry)
            db.commit()
            db.refresh(log_entry)
            
            # Detect
            alerts = detection_engine.analyze(log_data['message'])
            for alert_info in alerts:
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

            # Real-time Broadcast
            await manager.broadcast({
                "type": "log",
                "data": {
                    "id": log_entry.id,
                    "timestamp": log_entry.timestamp.isoformat(),
                    "host": log_entry.host,
                    "source_type": log_entry.source_type,
                    "severity": log_entry.severity,
                    "message": log_entry.message,
                    "normalized_data": log_entry.normalized_data
                }
            })

            # Index for Search (Async)
            from ..indexing import start_indexer
            search_doc = {
                "timestamp": log_entry.timestamp.isoformat(),
                "host": log_entry.host,
                "source_type": log_entry.source_type,
                "event_id": log_entry.event_id,
                "severity": log_entry.severity,
                "message": log_entry.message,
                "normalized_data": log_entry.normalized_data
            }
            asyncio.create_task(start_indexer.index_log(search_doc))
            
        except Exception as e:
            print(f"Error processing syslog: {e}")
        finally:
            db.close()

async def start_syslog_server(host="0.0.0.0", port=5140):
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: SyslogProtocol(),
        local_addr=(host, port)
    )
    print(f"📡 Syslog Server listening on {host}:{port}")
    return transport
