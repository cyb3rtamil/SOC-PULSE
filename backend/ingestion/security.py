import re
from datetime import datetime
from typing import List, Dict, Any

def parse_security_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses security logs from antivirus, IDS/IPS, and OS security modules.
    Extracts threat indicators, security events, and access violations.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            log_entry = parse_security_line(line, filename)
            if log_entry:
                logs.append(log_entry)
                
    except Exception as e:
        print(f"Security log parse error: {e}")
    
    return logs

def parse_security_line(line: str, filename: str) -> Dict[str, Any]:
    """
    Parse a single security log line.
    """
    log_data = {
        "source_type": "security",
        "host": "unknown",
        "severity": "WARNING",
        "security_category": "unknown",
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    # Detect security categories
    line_lower = line.lower()
    
    if any(keyword in line_lower for keyword in ['virus', 'malware', 'trojan', 'ransomware', 'infected']):
        log_data['security_category'] = 'malware_detection'
        log_data['severity'] = 'CRITICAL'
    elif any(keyword in line_lower for keyword in ['intrusion', 'attack', 'exploit', 'breach']):
        log_data['security_category'] = 'intrusion_attempt'
        log_data['severity'] = 'CRITICAL'
    elif any(keyword in line_lower for keyword in ['unauthorized', 'denied', 'forbidden', 'blocked']):
        log_data['security_category'] = 'access_violation'
        log_data['severity'] = 'WARNING'
    elif any(keyword in line_lower for keyword in ['firewall', 'dropped', 'rejected']):
        log_data['security_category'] = 'firewall_event'
        log_data['severity'] = 'INFO'
    elif any(keyword in line_lower for keyword in ['policy', 'violation', 'compliance']):
        log_data['security_category'] = 'policy_violation'
        log_data['severity'] = 'WARNING'
    
    # Extract common security log patterns
    
    # Pattern: Antivirus detection
    # Example: "Virus detected: Win32.Trojan in file C:\path\file.exe"
    av_pattern = r'(virus|malware|trojan|threat)\s+detected[:\s]+([^\s]+)\s+in\s+(.+)'
    match = re.search(av_pattern, line, re.IGNORECASE)
    if match:
        threat_type, threat_name, location = match.groups()
        log_data['normalized_data'] = {
            'threat_type': threat_type,
            'threat_name': threat_name,
            'location': location
        }
        log_data['message'] = f"Malware detected: {threat_name} at {location}"
        return log_data
    
    # Pattern: IDS/IPS alert
    # Example: "IDS Alert: Port scan detected from 192.168.1.100"
    ids_pattern = r'(ids|ips)\s+alert[:\s]+([^:]+)(?:from|source)[:\s]+([^\s]+)'
    match = re.search(ids_pattern, line, re.IGNORECASE)
    if match:
        system, alert_type, source = match.groups()
        log_data['normalized_data'] = {
            'system': system.upper(),
            'alert_type': alert_type.strip(),
            'source_ip': source
        }
        log_data['message'] = f"{system.upper()} Alert: {alert_type.strip()} from {source}"
        return log_data
    
    # Pattern: Access denied
    # Example: "Access denied for user john.doe to resource /admin/config"
    access_pattern = r'access\s+denied\s+for\s+user\s+([^\s]+)\s+to\s+(.+)'
    match = re.search(access_pattern, line, re.IGNORECASE)
    if match:
        user, resource = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'resource': resource.strip(),
            'action': 'access_denied'
        }
        log_data['message'] = f"Access denied: {user} attempted to access {resource.strip()}"
        return log_data
    
    # Pattern: Authentication failure
    # Example: "Authentication failed for user admin from 10.0.0.50"
    auth_pattern = r'authentication\s+failed\s+for\s+user\s+([^\s]+)(?:\s+from\s+([^\s]+))?'
    match = re.search(auth_pattern, line, re.IGNORECASE)
    if match:
        user, source_ip = match.groups()
        log_data['user'] = user
        log_data['security_category'] = 'authentication_failure'
        log_data['normalized_data'] = {
            'source_ip': source_ip if source_ip else 'unknown',
            'action': 'auth_failed'
        }
        return log_data
    
    # Pattern: Firewall block
    # Example: "Firewall blocked connection from 203.0.113.5:4444 to 192.168.1.10:445"
    fw_pattern = r'firewall\s+(?:blocked|dropped|rejected)\s+(?:connection\s+)?from\s+([^\s]+)\s+to\s+([^\s]+)'
    match = re.search(fw_pattern, line, re.IGNORECASE)
    if match:
        source, destination = match.groups()
        log_data['normalized_data'] = {
            'source': source,
            'destination': destination,
            'action': 'blocked'
        }
        log_data['message'] = f"Firewall blocked: {source} -> {destination}"
        return log_data
    
    # Extract IP addresses for context
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ips = re.findall(ip_pattern, line)
    if ips:
        log_data['normalized_data']['ip_addresses'] = ips
    
    return log_data
