import re
from datetime import datetime
from typing import List, Dict, Any

def parse_access_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses access logs from file servers, authentication systems, and resource management.
    Supports Apache/Nginx access logs, Windows file access, authentication logs.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            log_entry = parse_access_line(line, filename)
            if log_entry:
                logs.append(log_entry)
                
    except Exception as e:
        print(f"Access log parse error: {e}")
    
    return logs

def parse_access_line(line: str, filename: str) -> Dict[str, Any]:
    """
    Parse a single access log line.
    Extracts user, resource, access type, and authorization result.
    """
    log_data = {
        "source_type": "access",
        "host": "unknown",
        "severity": "INFO",
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    # Pattern 1: Apache/Nginx Common Log Format
    # Example: '192.168.1.5 - john [03/Jan/2026:10:30:45 +0000] "GET /admin/config HTTP/1.1" 403 1234'
    pattern1 = r'([0-9.]+)\s+-\s+([^\s]+)\s+\[([^\]]+)\]\s+"(\w+)\s+([^\s]+)\s+HTTP/[^"]+"\s+(\d+)\s+(\d+)'
    match = re.match(pattern1, line)
    if match:
        ip, user, timestamp, method, path, status_code, size = match.groups()
        log_data['user'] = user if user != '-' else 'anonymous'
        log_data['normalized_data'] = {
            'source_ip': ip,
            'method': method,
            'resource': path,
            'status_code': status_code,
            'response_size': size,
            'timestamp_str': timestamp
        }
        log_data['message'] = f"{method} {path} - {status_code}"
        
        # Flag unauthorized access
        if status_code in ['401', '403']:
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'unauthorized_access'
        elif status_code.startswith('5'):
            log_data['severity'] = 'ERROR'
        
        return log_data
    
    # Pattern 2: File access log
    # Example: "User alice accessed file /shared/documents/confidential.pdf - READ - SUCCESS"
    pattern2 = r'user\s+([^\s]+)\s+accessed\s+(?:file\s+)?([^\s]+)\s*[-:]\s*(read|write|delete|execute)\s*[-:]\s*(success|denied|failed)'
    match = re.search(pattern2, line, re.IGNORECASE)
    if match:
        user, resource, access_type, result = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'resource': resource,
            'access_type': access_type.upper(),
            'result': result.upper()
        }
        log_data['message'] = f"{user} {access_type.upper()} {resource} - {result.upper()}"
        
        if result.lower() in ['denied', 'failed']:
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'access_denied'
        
        # Flag sensitive file access
        if any(keyword in resource.lower() for keyword in ['confidential', 'secret', 'private', 'password']):
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'sensitive_file_access'
        
        return log_data
    
    # Pattern 3: Authentication log
    # Example: "Authentication successful for user bob from 10.0.0.25"
    pattern3 = r'authentication\s+(successful|failed|denied)\s+for\s+user\s+([^\s]+)(?:\s+from\s+([^\s]+))?'
    match = re.search(pattern3, line, re.IGNORECASE)
    if match:
        result, user, source = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'auth_result': result.upper(),
            'source': source if source else 'unknown'
        }
        log_data['message'] = f"Authentication {result} for {user}"
        
        if result.lower() in ['failed', 'denied']:
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'auth_failure'
        
        return log_data
    
    # Pattern 4: Resource access with permission
    # Example: "Access to \\server\share\data by DOMAIN\user - GRANTED"
    pattern4 = r'access\s+to\s+([^\s]+)\s+by\s+([^\s]+)\s*[-:]\s*(granted|denied)'
    match = re.search(pattern4, line, re.IGNORECASE)
    if match:
        resource, user, result = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'resource': resource,
            'result': result.upper()
        }
        log_data['message'] = f"Access to {resource} by {user} - {result.upper()}"
        
        if result.lower() == 'denied':
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'access_denied'
        
        return log_data
    
    # Pattern 5: Login attempts
    # Example: "Failed login attempt for user admin from 192.168.1.100 (attempt 5)"
    pattern5 = r'(failed|successful)\s+login\s+attempt\s+for\s+user\s+([^\s]+)(?:\s+from\s+([^\s]+))?(?:\s+\(attempt\s+(\d+)\))?'
    match = re.search(pattern5, line, re.IGNORECASE)
    if match:
        result, user, source, attempt_num = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'login_result': result.upper(),
            'source': source if source else 'unknown',
            'attempt_number': attempt_num if attempt_num else '1'
        }
        log_data['message'] = f"{result.capitalize()} login: {user}"
        
        if result.lower() == 'failed':
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'failed_login'
            
            # Flag brute force attempts
            if attempt_num and int(attempt_num) >= 3:
                log_data['severity'] = 'CRITICAL'
                log_data['security_category'] = 'brute_force_attempt'
        
        return log_data
    
    # Pattern 6: Session events
    # Example: "Session created for user charlie from 10.0.0.50"
    pattern6 = r'session\s+(created|terminated|expired)\s+for\s+user\s+([^\s]+)(?:\s+from\s+([^\s]+))?'
    match = re.search(pattern6, line, re.IGNORECASE)
    if match:
        event, user, source = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'session_event': event.upper(),
            'source': source if source else 'unknown'
        }
        log_data['message'] = f"Session {event} for {user}"
        return log_data
    
    # Extract user if mentioned
    user_pattern = r'user[:\s]+([^\s,]+)'
    match = re.search(user_pattern, line, re.IGNORECASE)
    if match and not log_data.get('user'):
        log_data['user'] = match.group(1)
    
    # Extract IP addresses
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ips = re.findall(ip_pattern, line)
    if ips and 'source_ip' not in log_data.get('normalized_data', {}):
        log_data['normalized_data']['ip_addresses'] = ips
    
    return log_data
