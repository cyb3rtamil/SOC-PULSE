import re
from datetime import datetime
from typing import List, Dict, Any

def parse_audit_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses audit logs tracking administrative actions, configuration changes,
    and compliance events.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            log_entry = parse_audit_line(line, filename)
            if log_entry:
                logs.append(log_entry)
                
    except Exception as e:
        print(f"Audit log parse error: {e}")
    
    return logs

def parse_audit_line(line: str, filename: str) -> Dict[str, Any]:
    """
    Parse a single audit log line.
    Extracts user, action, resource, and success/failure status.
    """
    log_data = {
        "source_type": "audit",
        "host": "unknown",
        "severity": "INFO",
        "security_category": "audit_trail",
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    # Pattern 1: User performed action on resource
    # Example: "User admin performed CREATE on /etc/config.conf - SUCCESS"
    pattern1 = r'user\s+([^\s]+)\s+performed\s+([^\s]+)\s+on\s+([^\s]+)\s*[-:]\s*(success|failure|failed|succeeded)'
    match = re.search(pattern1, line, re.IGNORECASE)
    if match:
        user, action, resource, status = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'action': action.upper(),
            'resource': resource,
            'status': 'success' if status.lower() in ['success', 'succeeded'] else 'failure'
        }
        log_data['severity'] = 'WARNING' if status.lower() in ['failure', 'failed'] else 'INFO'
        log_data['message'] = f"Audit: {user} {action.upper()} {resource} - {status.upper()}"
        
        # Flag high-risk actions
        if action.upper() in ['DELETE', 'MODIFY', 'CHANGE', 'UPDATE'] and 'config' in resource.lower():
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'configuration_change'
        
        return log_data
    
    # Pattern 2: Action by user on object
    # Example: "Configuration changed by john.doe: firewall_rules modified"
    pattern2 = r'([^\s]+)\s+(changed|modified|created|deleted|updated)\s+by\s+([^\s:]+)[:\s]*(.+)?'
    match = re.search(pattern2, line, re.IGNORECASE)
    if match:
        resource, action, user, details = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'action': action.upper(),
            'resource': resource,
            'details': details.strip() if details else ''
        }
        log_data['message'] = f"Audit: {user} {action} {resource}"
        
        if action.lower() in ['deleted', 'modified', 'changed']:
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'administrative_action'
        
        return log_data
    
    # Pattern 3: Privilege escalation
    # Example: "User bob escalated privileges to root"
    pattern3 = r'user\s+([^\s]+)\s+(?:escalated|elevated)\s+privileges\s+to\s+([^\s]+)'
    match = re.search(pattern3, line, re.IGNORECASE)
    if match:
        user, target_privilege = match.groups()
        log_data['user'] = user
        log_data['severity'] = 'CRITICAL'
        log_data['security_category'] = 'privilege_escalation'
        log_data['normalized_data'] = {
            'action': 'PRIVILEGE_ESCALATION',
            'target_privilege': target_privilege
        }
        log_data['message'] = f"Privilege escalation: {user} -> {target_privilege}"
        return log_data
    
    # Pattern 4: Login/Logout events
    # Example: "User alice logged in from 192.168.1.50"
    pattern4 = r'user\s+([^\s]+)\s+(logged\s+in|logged\s+out|login|logout)(?:\s+from\s+([^\s]+))?'
    match = re.search(pattern4, line, re.IGNORECASE)
    if match:
        user, action, source = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'action': 'LOGIN' if 'in' in action.lower() else 'LOGOUT',
            'source': source if source else 'unknown'
        }
        log_data['message'] = f"Audit: {user} {action}"
        if source:
            log_data['message'] += f" from {source}"
        return log_data
    
    # Pattern 5: Permission changes
    # Example: "Permissions changed on /var/www/html by root: 755 -> 777"
    pattern5 = r'permissions?\s+changed\s+on\s+([^\s]+)\s+by\s+([^\s:]+)'
    match = re.search(pattern5, line, re.IGNORECASE)
    if match:
        resource, user = match.groups()
        log_data['user'] = user
        log_data['severity'] = 'WARNING'
        log_data['security_category'] = 'permission_change'
        log_data['normalized_data'] = {
            'action': 'PERMISSION_CHANGE',
            'resource': resource
        }
        log_data['message'] = f"Permission change: {resource} by {user}"
        return log_data
    
    # Pattern 6: Account management
    # Example: "Account created: newuser by admin"
    pattern6 = r'account\s+(created|deleted|modified|disabled|enabled)[:\s]+([^\s]+)\s+by\s+([^\s]+)'
    match = re.search(pattern6, line, re.IGNORECASE)
    if match:
        action, target_account, user = match.groups()
        log_data['user'] = user
        log_data['severity'] = 'WARNING' if action.lower() in ['created', 'deleted'] else 'INFO'
        log_data['security_category'] = 'account_management'
        log_data['normalized_data'] = {
            'action': f'ACCOUNT_{action.upper()}',
            'target_account': target_account
        }
        log_data['message'] = f"Account {action}: {target_account} by {user}"
        return log_data
    
    # Extract user if mentioned anywhere
    user_pattern = r'user[:\s]+([^\s,]+)'
    match = re.search(user_pattern, line, re.IGNORECASE)
    if match and not log_data.get('user'):
        log_data['user'] = match.group(1)
    
    return log_data
