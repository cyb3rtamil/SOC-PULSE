import re
from datetime import datetime
from typing import Dict, Any

# Common Regex Patterns
PATTERNS = {
    # RFC3164: <PRI>TIMESTAMP HOSTNAME TAG: MESSAGE
    "syslog_rfc3164": r"^<(\d+)>([A-M][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s*(.*)$",
    # RFC5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID ...
    "syslog_rfc5424": r"^<(\d+)>\d\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$",
    # Apache/Nginx Combined
    "web_combined": r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (.*?) (\S+)" (\d+) (\d+) "(.*?)" "(.*?)"$',
    # Key-Value pairs (e.g., key=value or key="value")
    "kv_pairs": r'([a-zA-Z0-9_.-]+)=(?:"([^"]*)"|([^ ]+))'
}

def normalize_log(raw_data: str, source_type: str = "generic") -> Dict[str, Any]:
    """
    Standardizes logs into a common schema using Regex/Grok-like patterns.
    Returns a dictionary matching the LogEntry model fields.
    """
    normalized = {
        "timestamp": datetime.utcnow(),
        "host": "unknown",
        "source_type": source_type,
        "event_id": None,
        "user": None,
        "app_name": None,
        "severity": "INFO",
        "security_category": None,
        "message": raw_data,
        "raw_content": raw_data,
        "normalized_data": {}
    }
    
    try:
        # Detect Syslog formats (RFC3164 / RFC5424)
        if source_type == "syslog" or source_type == "generic":
            match_3164 = re.match(PATTERNS["syslog_rfc3164"], raw_data)
            match_5424 = re.match(PATTERNS["syslog_rfc5424"], raw_data)
            
            if match_3164:
                pri, ts, host, tag, msg = match_3164.groups()
                normalized['host'] = host
                normalized['app_name'] = tag
                normalized['message'] = msg
                normalized['severity'] = _pri_to_severity(pri)
                
                # Attempt to parse inner message as K/V
                kv_data = _parse_kv(msg)
                if kv_data:
                    normalized['normalized_data'] = kv_data
                    if 'event_id' in kv_data: normalized['event_id'] = kv_data['event_id']
                    if 'user' in kv_data: normalized['user'] = kv_data['user']
                    if 'src_ip' in kv_data: normalized['normalized_data']['source_ip'] = kv_data['src_ip']

            elif match_5424:
                pri, ts, host, app, pid, msgid, msg = match_5424.groups()
                normalized['host'] = host
                normalized['app_name'] = app
                normalized['event_id'] = msgid if msgid != '-' else None
                normalized['message'] = msg.strip()
                normalized['severity'] = _pri_to_severity(pri)
                normalized['pid'] = pid if pid != '-' else None

                kv_data = _parse_kv(msg)
                if kv_data:
                    normalized['normalized_data'] = kv_data

        elif source_type == "api_json":
            if isinstance(raw_data, dict):
                normalized.update({k: v for k, v in raw_data.items() if k in normalized})
                if 'message' not in raw_data:
                    normalized['message'] = str(raw_data)
                normalized['raw_content'] = str(raw_data)

        # Try Web/Apache format if generic
        if source_type == "generic" or source_type == "application":
            web_match = re.match(PATTERNS["web_combined"], raw_data)
            if web_match:
                ip, ts, method, path, proto, status, size, ref, agent = web_match.groups()
                normalized['host'] = ip
                normalized['message'] = f"{method} {path} {status}"
                normalized['normalized_data'] = {
                    "source_ip": ip,
                    "method": method,
                    "path": path,
                    "status_code": status,
                    "user_agent": agent
                }
                if int(status) >= 500: normalized['severity'] = "ERROR"
                elif int(status) >= 400: normalized['severity'] = "WARNING"

    except Exception as e:
        print(f"Normalization error: {e}")
        
    return normalized

def _pri_to_severity(pri: str) -> str:
    try:
        p = int(pri)
        severity = p & 7
        # Mapping Syslog severity (0-7) to string
        levels = ["CRITICAL", "CRITICAL", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"]
        return levels[severity] if 0 <= severity <= 7 else "INFO"
    except:
        return "INFO"

def _parse_kv(text: str) -> Dict[str, Any]:
    """Parse key=value pairs from a string."""
    data = {}
    for match in re.finditer(PATTERNS["kv_pairs"], text):
        key = match.group(1)
        # value is either group 2 (quoted) or group 3 (unquoted)
        val = match.group(2) if match.group(2) is not None else match.group(3)
        data[key] = val
    return data

