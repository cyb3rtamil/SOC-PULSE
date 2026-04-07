import json
import re
from datetime import datetime
from typing import List, Dict, Any

def parse_application_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses application logs from various formats (JSON, plain text, structured).
    Supports common frameworks: Java, .NET, Python, Node.js logging formats.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            log_entry = parse_application_line(line, filename, line_num)
            if log_entry:
                logs.append(log_entry)
                
    except Exception as e:
        print(f"Application log parse error: {e}")
    
    return logs

def parse_application_line(line: str, filename: str, line_num: int) -> Dict[str, Any]:
    """
    Parse a single application log line.
    Detects format and extracts relevant fields.
    """
    log_data = {
        "source_type": "application",
        "host": "unknown",
        "app_name": extract_app_name(filename),
        "severity": "INFO",
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    # Try JSON format first
    if line.strip().startswith('{'):
        try:
            json_data = json.loads(line)
            log_data.update(parse_json_log(json_data))
            return log_data
        except json.JSONDecodeError:
            pass
    
    # Try common structured formats
    # Format: [TIMESTAMP] [LEVEL] [LOGGER] - MESSAGE
    pattern1 = r'\[([^\]]+)\]\s*\[([^\]]+)\]\s*\[([^\]]+)\]\s*-?\s*(.+)'
    match = re.match(pattern1, line)
    if match:
        timestamp_str, level, logger, message = match.groups()
        log_data['severity'] = normalize_severity(level)
        log_data['app_name'] = logger.split('.')[-1] if '.' in logger else logger
        log_data['message'] = message
        log_data['normalized_data'] = {
            'logger': logger,
            'raw_timestamp': timestamp_str
        }
        return log_data
    
    # Format: TIMESTAMP LEVEL LOGGER: MESSAGE
    pattern2 = r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[^\s]*)\s+(\w+)\s+([^:]+):\s*(.+)'
    match = re.match(pattern2, line)
    if match:
        timestamp_str, level, logger, message = match.groups()
        log_data['severity'] = normalize_severity(level)
        log_data['app_name'] = logger.strip()
        log_data['message'] = message
        log_data['normalized_data'] = {
            'logger': logger,
            'raw_timestamp': timestamp_str
        }
        return log_data
    
    # Format: LEVEL - MESSAGE (simple format)
    pattern3 = r'(\w+)\s*[-:]\s*(.+)'
    match = re.match(pattern3, line)
    if match:
        level, message = match.groups()
        if level.upper() in ['DEBUG', 'INFO', 'WARN', 'WARNING', 'ERROR', 'FATAL', 'CRITICAL']:
            log_data['severity'] = normalize_severity(level)
            log_data['message'] = message
            return log_data
    
    # Default: treat as plain message
    return log_data

def parse_json_log(json_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract fields from JSON-formatted application logs.
    """
    result = {}
    
    # Common JSON log fields
    if 'level' in json_data:
        result['severity'] = normalize_severity(json_data['level'])
    elif 'severity' in json_data:
        result['severity'] = normalize_severity(json_data['severity'])
    
    if 'message' in json_data:
        result['message'] = json_data['message']
    elif 'msg' in json_data:
        result['message'] = json_data['msg']
    
    if 'logger' in json_data or 'name' in json_data:
        result['app_name'] = json_data.get('logger') or json_data.get('name')
    
    if 'hostname' in json_data or 'host' in json_data:
        result['host'] = json_data.get('hostname') or json_data.get('host')
    
    if 'user' in json_data:
        result['user'] = json_data['user']
    
    # Store all JSON data for reference
    result['normalized_data'] = json_data
    
    return result

def extract_app_name(filename: str) -> str:
    """
    Extract application name from filename.
    """
    # Remove path and extension
    name = filename.split('/')[-1].split('\\')[-1]
    name = name.rsplit('.', 1)[0]
    
    # Common patterns: app.log, app-2024-01-01.log, app_error.log
    name = re.sub(r'[-_]\d{4}-\d{2}-\d{2}', '', name)
    name = re.sub(r'[-_](log|error|debug|info)$', '', name, flags=re.IGNORECASE)
    
    return name if name else "unknown"

def normalize_severity(level: str) -> str:
    """
    Normalize severity levels to standard values.
    """
    level_upper = level.upper().strip()
    
    severity_map = {
        'TRACE': 'DEBUG',
        'DEBUG': 'DEBUG',
        'INFO': 'INFO',
        'INFORMATION': 'INFO',
        'WARN': 'WARNING',
        'WARNING': 'WARNING',
        'ERROR': 'ERROR',
        'ERR': 'ERROR',
        'FATAL': 'CRITICAL',
        'CRITICAL': 'CRITICAL',
        'SEVERE': 'CRITICAL'
    }
    
    return severity_map.get(level_upper, 'INFO')
