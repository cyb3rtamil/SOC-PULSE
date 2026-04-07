import time
import subprocess
import datetime
import sys
import os
from sqlalchemy.orm import Session

# Ensure backend modules can be imported
sys.path.append(os.getcwd())

from backend.database import SessionLocal
from backend import models
from backend.ingestion import windows
from backend.detection import detection_engine

import json

# Load Config
CONFIG_FILE = "agent_config.json"
DEFAULT_CONFIG = {
    "windows_events": ["Security", "System", "Application"],
    "file_sources": {}
}

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r') as f:
                return json.load(f)
        except:
            pass
    return DEFAULT_CONFIG

class FileTailer:
    def __init__(self, file_path, source_type):
        self.file_path = file_path
        self.source_type = source_type
        self.position = 0
        
        # Start at end of file if it exists (don't ingest old logs on startup)
        if os.path.exists(file_path):
            self.position = os.path.getsize(file_path)

    def check(self):
        logs = []
        if not os.path.exists(self.file_path):
            return logs
            
        try:
            current_size = os.path.getsize(self.file_path)
            if current_size < self.position:
                # File truncated
                self.position = 0
            
            if current_size > self.position:
                with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    f.seek(self.position)
                    lines = f.readlines()
                    self.position = f.tell()
                    
                    for line in lines:
                        if line.strip():
                            logs.append({
                                "message": line.strip(),
                                "source_type": self.source_type,
                                "timestamp": datetime.datetime.utcnow(),
                                "host": "localhost" # Presumed locol
                            })
        except Exception as e:
            print(f"Error tailing {self.file_path}: {e}")
            
        return logs

def get_last_timestamp(db: Session, source_type: str):
    last_log = db.query(models.LogEntry)\
                 .filter(models.LogEntry.source_type == source_type)\
                 .order_by(models.LogEntry.timestamp.desc())\
                 .first()
    return last_log.timestamp if last_log else None

def fetch_events(channel, since_dt):
    """
    Fetches Windows Events from a specific channel since a given datetime using PowerShell.
    Returns a string containing XML events wrapped in <Events> tags.
    """
    # Format timestamp for XPath (UTC ISO 8601)
    # Ensure we strictly use the passed time, formatted correctly
    # PowerShell XPath expects: YYYY-MM-DDTHH:MM:SS.mmmZ
    ts_str = since_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    
    # Construct PowerShell command
    # We use FilterXPath for efficiency
    ps_command = f"""
    Get-WinEvent -LogName "{channel}" -ErrorAction SilentlyContinue -FilterXPath "*[System[TimeCreated[@SystemTime>='{ts_str}']]]" | 
    Sort-Object TimeCreated | 
    ForEach-Object {{ $_.ToXml() }}
    """
    
    try:
        # Run PowerShell
        cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_command]
        
        # Use simple subprocess run
        result = subprocess.run(cmd, capture_output=True, text=True, encoding='oem') # 'oem' usually works for Windows console output
        
        output = result.stdout.strip()
        
        if not output:
             # print(f"[{channel}] No events found since {ts_str}")
             return None
             
        # Wrap in <Events> if not empty, to help the parser
        print(f"[{channel}] Fetched {len(output)} bytes of XML data.")
        return f"<Events>{output}</Events>"
        
    except Exception as e:
        print(f"Error fetching windows events for {channel}: {e}")
        return None

def run_agent():
    print("🕵️ Real-time Log Agent Started...")
    config = load_config()
    
    windows_channels = config.get("windows_events", [])
    file_sources = config.get("file_sources", {})
    
    print(f"   Monitoring Windows Channels: {', '.join(windows_channels)}")
    print(f"   Monitoring Files: {len(file_sources)} paths configured")
    
    # Initialize Windows Cursors
    db = SessionLocal()
    cursors = {}
    for ch in windows_channels:
        last_ts = get_last_timestamp(db, ch)
        if last_ts:
            cursors[ch] = last_ts
            print(f"   [{ch}] Resuming from: {last_ts}")
        else:
            # Default to now if no prior logs, or maybe 1 hour back
            cursors[ch] = datetime.datetime.utcnow() - datetime.timedelta(hours=1)
            print(f"   [{ch}] Starting fresh (from 1 hour ago): {cursors[ch]}")
    db.close()
    
    # Initialize File Tailers
    tailers = []
    for src, path in file_sources.items():
        if os.path.exists(path):
            print(f"   - Tailing {src}: {path}")
            tailers.append(FileTailer(path, src))
        else:
            print(f"   ⚠️ File not found (skipping): {path}")

    while True:
        db = SessionLocal()
        
        # 1. Process Windows Events
        for channel in windows_channels:
            try:
                since = cursors[channel]
                xml_data = fetch_events(channel, since)
                
                if xml_data:
                    parsed_logs = windows.parse_windows_xml(xml_data.encode('utf-8'))
                    if parsed_logs:
                        max_ts = since
                        count = 0
                        for log_data in parsed_logs:
                            if log_data['timestamp'] <= since: continue
                            
                            # --- Intelligent Re-classification for "Real" Categories ---
                            # Map specific Windows Events to our generic categories (Access, Network, etc.)
                            event_id = str(log_data.get('event_id'))
                            channel = channel

                            # Access Logs (Logon/Logoff/Auth)
                            if channel == 'Security' and event_id in ['4624', '4625', '4634', '4648', '4768', '4769', '4776']:
                                log_data['source_type'] = 'access'
                            
                            # Network Logs (Firewall/Connection - if enabled in Audit Policy)
                            elif channel == 'Security' and event_id in ['5156', '5154', '5158', '5031']:
                                log_data['source_type'] = 'network'
                            
                            # Application Logs
                            elif channel == 'Application':
                                log_data['source_type'] = 'application'

                            # Windows Update -> System
                            elif 'WindowsUpdateClient' in channel:
                                log_data['source_type'] = 'system'
                            
                            # Task Scheduler -> System
                            elif 'TaskScheduler' in channel:
                                log_data['source_type'] = 'system'

                            # Terminal Services -> Access
                            elif 'TerminalServices' in channel:
                                log_data['source_type'] = 'access'

                            # Keep others as their original channel (System, Security, etc.)
                            # -----------------------------------------------------------

                            process_and_broadcast(db, log_data)
                            
                            if log_data['timestamp'] > max_ts:
                                max_ts = log_data['timestamp']
                            count += 1
                        
                        if count > 0:
                            print(f"   [{channel}] Processed {count} logs")
                        
                        cursors[channel] = max_ts
            except Exception as e:
                # print(f"Error processing windows {channel}: {e}")
                pass

        # 2. Process File Logs
        from backend.normalization import normalize_log
        from backend.ingestion import network, application
        
        for tailer in tailers:
            new_logs = tailer.check()
            for log_simple in new_logs:
                line = log_simple['message']
                source = tailer.source_type
                
                # Route to specific parsers if available
                if source == 'network':
                    log_data = network.parse_network_line(line, "stream")
                elif source == 'application':
                    log_data = application.parse_application_line(line, "stream", 0)
                else:
                    # Fallback to generic normalization
                    log_data = normalize_log(line, source_type=source)
                
                # Ensure core fields
                if log_data.get('host') == 'unknown' or not log_data.get('host'):
                    log_data['host'] = 'localhost'
                if not log_data.get('timestamp'):
                     log_data['timestamp'] = datetime.datetime.utcnow()
                
                process_and_broadcast(db, log_data)

        db.close()
        time.sleep(2) # Polling interval

def process_and_broadcast(db, log_data):
    try:
        # Save
        log_entry = models.LogEntry(**log_data)
        db.add(log_entry)
        db.commit()
        db.refresh(log_entry)
        
        # Analyze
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
        
        # Broadcast
        try:
            import requests
            import json
            payload = {
                "id": log_entry.id,
                "timestamp": log_entry.timestamp.isoformat(),
                "host": log_entry.host,
                "source_type": log_entry.source_type,
                "severity": log_entry.severity,
                "message": log_entry.message,
                "normalized_data": log_entry.normalized_data or {}
            }
            
            # Use 127.0.0.1 to avoid localhost resolution issues & timeout to prevent blocking
            requests.post(
                "http://127.0.0.1:8001/realtime/broadcast", 
                json=payload, 
                timeout=2
            )
            
        except Exception as  e:
            # Silently fail on broadcast connection errors to keep the agent running smooth
            # print(f"Broadcast Failed: {e}")
            pass
            
    except Exception as e:
        print(f"Error saving/broadcasting log: {e}")

if __name__ == "__main__":
    try:
        run_agent()
    except KeyboardInterrupt:
        print("Agent stopped.")
