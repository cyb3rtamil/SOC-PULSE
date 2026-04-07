import re
from datetime import datetime
from typing import List, Dict, Any

def parse_error_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses error logs from OS, applications, and middleware.
    Extracts error codes, stack traces, severity, and affected components.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        i = 0
        while i < len(lines):
            line = lines[i]
            if not line.strip():
                i += 1
                continue
            
            # Check if this is a multi-line error (stack trace)
            log_entry, lines_consumed = parse_error_entry(lines, i, filename)
            if log_entry:
                logs.append(log_entry)
            i += lines_consumed
                
    except Exception as e:
        print(f"Error log parse error: {e}")
    
    return logs

def parse_error_entry(lines: List[str], start_idx: int, filename: str) -> tuple:
    """
    Parse an error log entry, potentially spanning multiple lines.
    Returns (log_data, lines_consumed)
    """
    line = lines[start_idx]
    
    log_data = {
        "source_type": "error",
        "host": "unknown",
        "severity": "ERROR",
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    lines_consumed = 1
    
    # Pattern 1: Standard error format
    # Example: "[ERROR] 2026-01-03 10:30:45 - Database connection failed: Connection timeout"
    pattern1 = r'\[?(ERROR|FATAL|CRITICAL|EXCEPTION|WARN(?:ING)?)\]?\s+([^\s]+\s+[^\s]+)?\s*[-:]\s*(.+)'
    match = re.match(pattern1, line, re.IGNORECASE)
    if match:
        severity, timestamp, message = match.groups()
        log_data['severity'] = normalize_error_severity(severity)
        log_data['message'] = message
        log_data['normalized_data'] = {
            'error_level': severity.upper(),
            'timestamp_str': timestamp if timestamp else ''
        }
        
        # Check for stack trace in following lines
        stack_trace = []
        for i in range(start_idx + 1, min(start_idx + 20, len(lines))):
            next_line = lines[i]
            if is_stack_trace_line(next_line):
                stack_trace.append(next_line.strip())
                lines_consumed += 1
            else:
                break
        
        if stack_trace:
            log_data['normalized_data']['stack_trace'] = '\n'.join(stack_trace)
            log_data['raw_content'] = line + '\n' + '\n'.join(stack_trace)
        
        return log_data, lines_consumed
    
    # Pattern 2: Exception with class name
    # Example: "java.lang.NullPointerException: Cannot invoke method on null object"
    pattern2 = r'([a-zA-Z.]+(?:Exception|Error))[:\s]+(.+)'
    match = re.match(pattern2, line)
    if match:
        exception_class, message = match.groups()
        log_data['severity'] = 'CRITICAL' if 'Error' in exception_class else 'ERROR'
        log_data['message'] = f"{exception_class}: {message}"
        log_data['normalized_data'] = {
            'exception_class': exception_class,
            'exception_message': message
        }
        
        # Collect stack trace
        stack_trace = []
        for i in range(start_idx + 1, min(start_idx + 30, len(lines))):
            next_line = lines[i]
            if is_stack_trace_line(next_line) or next_line.strip().startswith('at '):
                stack_trace.append(next_line.strip())
                lines_consumed += 1
            else:
                break
        
        if stack_trace:
            log_data['normalized_data']['stack_trace'] = '\n'.join(stack_trace)
            log_data['raw_content'] = line + '\n' + '\n'.join(stack_trace)
        
        return log_data, lines_consumed
    
    # Pattern 3: Error code format
    # Example: "Error 0x80070005: Access is denied"
    pattern3 = r'error\s+(0x[0-9a-f]+|\d+)[:\s]+(.+)'
    match = re.search(pattern3, line, re.IGNORECASE)
    if match:
        error_code, message = match.groups()
        log_data['message'] = f"Error {error_code}: {message}"
        log_data['normalized_data'] = {
            'error_code': error_code,
            'error_message': message
        }
        return log_data, lines_consumed
    
    # Pattern 4: Component failure
    # Example: "Database service failed to start: Port 5432 already in use"
    pattern4 = r'([^\s]+)\s+(?:service|component|module)\s+failed\s+to\s+([^:]+)[:\s]+(.+)'
    match = re.search(pattern4, line, re.IGNORECASE)
    if match:
        component, action, reason = match.groups()
        log_data['severity'] = 'CRITICAL'
        log_data['app_name'] = component
        log_data['message'] = f"{component} failed to {action}: {reason}"
        log_data['normalized_data'] = {
            'component': component,
            'failed_action': action,
            'failure_reason': reason
        }
        return log_data, lines_consumed
    
    # Pattern 5: System error
    # Example: "Kernel panic - not syncing: VFS: Unable to mount root fs"
    pattern5 = r'(kernel\s+panic|system\s+error|critical\s+error)[:\s-]+(.+)'
    match = re.search(pattern5, line, re.IGNORECASE)
    if match:
        error_type, message = match.groups()
        log_data['severity'] = 'CRITICAL'
        log_data['message'] = f"{error_type.upper()}: {message}"
        log_data['normalized_data'] = {
            'error_type': error_type.strip(),
            'critical': True
        }
        return log_data, lines_consumed
    
    # Pattern 6: Segmentation fault / crash
    # Example: "Segmentation fault at address 0x00000000"
    pattern6 = r'(segmentation\s+fault|segfault|core\s+dumped|crash)(?:\s+at\s+address\s+([0-9a-fx]+))?'
    match = re.search(pattern6, line, re.IGNORECASE)
    if match:
        error_type, address = match.groups()
        log_data['severity'] = 'CRITICAL'
        log_data['message'] = f"Application crash: {error_type}"
        log_data['normalized_data'] = {
            'crash_type': error_type,
            'memory_address': address if address else 'unknown'
        }
        return log_data, lines_consumed
    
    # Pattern 7: Resource exhaustion
    # Example: "Out of memory: Kill process 1234 (apache2)"
    pattern7 = r'(out\s+of\s+memory|disk\s+full|no\s+space\s+left|resource\s+exhausted)'
    match = re.search(pattern7, line, re.IGNORECASE)
    if match:
        error_type = match.group(1)
        log_data['severity'] = 'CRITICAL'
        log_data['message'] = line
        log_data['normalized_data'] = {
            'resource_error': error_type,
            'critical': True
        }
        return log_data, lines_consumed
    
    # Check if line contains error keywords
    error_keywords = ['error', 'exception', 'failed', 'failure', 'fatal', 'critical']
    if any(keyword in line.lower() for keyword in error_keywords):
        log_data['severity'] = 'ERROR'
        return log_data, lines_consumed
    
    # Default: treat as info if no error pattern matched
    log_data['severity'] = 'INFO'
    return log_data, lines_consumed

def is_stack_trace_line(line: str) -> bool:
    """
    Determine if a line is part of a stack trace.
    """
    line = line.strip()
    
    # Common stack trace patterns
    patterns = [
        r'^\s+at\s+',  # Java/C# style
        r'^\s+File\s+"[^"]+",\s+line\s+\d+',  # Python style
        r'^\s+in\s+[^\s]+\s+at\s+line\s+\d+',  # PHP style
        r'^\s*\d+\s+[^\s]+\s+0x[0-9a-f]+',  # C/C++ style
        r'^\s+\w+\.\w+\([^\)]*\)',  # Method calls
        r'^\s+Caused by:',  # Exception chain
        r'^\s+\.\.\.\s+\d+\s+more',  # Truncated stack trace
    ]
    
    return any(re.match(pattern, line) for pattern in patterns)

def normalize_error_severity(level: str) -> str:
    """
    Normalize error severity levels.
    """
    level_upper = level.upper().strip()
    
    severity_map = {
        'WARN': 'WARNING',
        'WARNING': 'WARNING',
        'ERROR': 'ERROR',
        'ERR': 'ERROR',
        'FATAL': 'CRITICAL',
        'CRITICAL': 'CRITICAL',
        'EXCEPTION': 'ERROR'
    }
    
    return severity_map.get(level_upper, 'ERROR')
