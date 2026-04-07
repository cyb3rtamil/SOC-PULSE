import re
from datetime import datetime
from typing import List, Dict, Any

def parse_database_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses database logs from SQL/NoSQL databases.
    Extracts query types, execution times, affected tables, users, and transactions.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            log_entry = parse_database_line(line, filename)
            if log_entry:
                logs.append(log_entry)
                
    except Exception as e:
        print(f"Database log parse error: {e}")
    
    return logs

def parse_database_line(line: str, filename: str) -> Dict[str, Any]:
    """
    Parse a single database log line.
    """
    log_data = {
        "source_type": "database",
        "host": "unknown",
        "severity": "INFO",
        "app_name": extract_db_name(filename),
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    # Pattern 1: SQL query execution
    # Example: "2026-01-03 10:30:45 [user: admin] Query: SELECT * FROM users WHERE id=1 - Duration: 0.05s"
    pattern1 = r'\[user:\s*([^\]]+)\]\s*Query:\s*([^-]+)\s*-\s*Duration:\s*([\d.]+)s'
    match = re.search(pattern1, line, re.IGNORECASE)
    if match:
        user, query, duration = match.groups()
        log_data['user'] = user.strip()
        log_data['normalized_data'] = {
            'query': query.strip(),
            'duration_seconds': float(duration),
            'query_type': extract_query_type(query)
        }
        log_data['message'] = f"Query by {user}: {query.strip()[:100]}"
        
        # Flag slow queries
        if float(duration) > 1.0:
            log_data['severity'] = 'WARNING'
            log_data['normalized_data']['slow_query'] = True
        
        # Flag suspicious queries
        if is_suspicious_query(query):
            log_data['severity'] = 'CRITICAL'
            log_data['security_category'] = 'suspicious_query'
        
        return log_data
    
    # Pattern 2: Simple query log
    # Example: "Query executed: DELETE FROM sessions WHERE expired=true"
    pattern2 = r'query\s+executed:\s*(.+)'
    match = re.search(pattern2, line, re.IGNORECASE)
    if match:
        query = match.group(1)
        log_data['normalized_data'] = {
            'query': query.strip(),
            'query_type': extract_query_type(query)
        }
        log_data['message'] = f"Query: {query.strip()[:100]}"
        
        if is_suspicious_query(query):
            log_data['severity'] = 'CRITICAL'
            log_data['security_category'] = 'suspicious_query'
        
        return log_data
    
    # Pattern 3: Connection events
    # Example: "Connection established from 192.168.1.50 for user dbadmin"
    pattern3 = r'connection\s+(established|closed|failed)\s+(?:from\s+([^\s]+)\s+)?for\s+user\s+([^\s]+)'
    match = re.search(pattern3, line, re.IGNORECASE)
    if match:
        event, source, user = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'connection_event': event.upper(),
            'source': source if source else 'unknown'
        }
        log_data['message'] = f"Connection {event} for {user}"
        
        if event.lower() == 'failed':
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'connection_failure'
        
        return log_data
    
    # Pattern 4: Transaction log
    # Example: "Transaction started by user app_user - ID: TXN-12345"
    pattern4 = r'transaction\s+(started|committed|rolled\s+back|aborted)\s+by\s+user\s+([^\s]+)(?:\s+-\s+ID:\s+([^\s]+))?'
    match = re.search(pattern4, line, re.IGNORECASE)
    if match:
        event, user, txn_id = match.groups()
        log_data['user'] = user
        log_data['normalized_data'] = {
            'transaction_event': event.upper().replace(' ', '_'),
            'transaction_id': txn_id if txn_id else 'unknown'
        }
        log_data['message'] = f"Transaction {event} by {user}"
        
        if 'rolled back' in event.lower() or 'aborted' in event.lower():
            log_data['severity'] = 'WARNING'
        
        return log_data
    
    # Pattern 5: Database errors
    # Example: "ERROR: deadlock detected - Process 1234 waiting for lock on table users"
    pattern5 = r'error:\s*(deadlock|lock\s+timeout|constraint\s+violation|syntax\s+error)(?:\s*[-:]\s*(.+))?'
    match = re.search(pattern5, line, re.IGNORECASE)
    if match:
        error_type, details = match.groups()
        log_data['severity'] = 'ERROR'
        log_data['normalized_data'] = {
            'error_type': error_type.strip(),
            'error_details': details.strip() if details else ''
        }
        log_data['message'] = f"Database error: {error_type}"
        return log_data
    
    # Pattern 6: Table operations
    # Example: "Table 'users' modified: 150 rows affected"
    pattern6 = r'table\s+[\'"]?([^\s\'"]+)[\'"]?\s+(created|dropped|modified|truncated)(?::\s*(\d+)\s+rows?\s+affected)?'
    match = re.search(pattern6, line, re.IGNORECASE)
    if match:
        table, operation, rows = match.groups()
        log_data['normalized_data'] = {
            'table': table,
            'operation': operation.upper(),
            'rows_affected': int(rows) if rows else 0
        }
        log_data['message'] = f"Table {operation}: {table}"
        
        if operation.lower() in ['dropped', 'truncated']:
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'data_modification'
        
        return log_data
    
    # Pattern 7: Authentication
    # Example: "Authentication failed for user 'admin' - Invalid password"
    pattern7 = r'authentication\s+(failed|successful)\s+for\s+user\s+[\'"]?([^\s\'"]+)[\'"]?'
    match = re.search(pattern7, line, re.IGNORECASE)
    if match:
        result, user = match.groups()
        log_data['user'] = user
        log_data['security_category'] = 'database_auth'
        log_data['normalized_data'] = {
            'auth_result': result.upper()
        }
        
        if result.lower() == 'failed':
            log_data['severity'] = 'WARNING'
        
        return log_data
    
    # Detect SQL injection attempts in the line
    if is_sql_injection_attempt(line):
        log_data['severity'] = 'CRITICAL'
        log_data['security_category'] = 'sql_injection_attempt'
        log_data['message'] = "Potential SQL injection detected"
    
    return log_data

def extract_db_name(filename: str) -> str:
    """
    Extract database name from filename.
    """
    name = filename.split('/')[-1].split('\\')[-1]
    name = name.rsplit('.', 1)[0]
    
    # Common patterns: postgres.log, mysql-error.log
    for db_type in ['postgres', 'mysql', 'mongodb', 'oracle', 'mssql', 'mariadb']:
        if db_type in name.lower():
            return db_type
    
    return name if name else "database"

def extract_query_type(query: str) -> str:
    """
    Extract the type of SQL query.
    """
    query_upper = query.strip().upper()
    
    if query_upper.startswith('SELECT'):
        return 'SELECT'
    elif query_upper.startswith('INSERT'):
        return 'INSERT'
    elif query_upper.startswith('UPDATE'):
        return 'UPDATE'
    elif query_upper.startswith('DELETE'):
        return 'DELETE'
    elif query_upper.startswith('CREATE'):
        return 'CREATE'
    elif query_upper.startswith('DROP'):
        return 'DROP'
    elif query_upper.startswith('ALTER'):
        return 'ALTER'
    elif query_upper.startswith('GRANT'):
        return 'GRANT'
    elif query_upper.startswith('REVOKE'):
        return 'REVOKE'
    else:
        return 'OTHER'

def is_suspicious_query(query: str) -> bool:
    """
    Detect potentially malicious SQL queries.
    """
    query_lower = query.lower()
    
    # SQL injection patterns
    suspicious_patterns = [
        r"'\s*or\s+'?1'?\s*=\s*'?1",  # ' OR '1'='1
        r";\s*drop\s+table",  # ; DROP TABLE
        r";\s*delete\s+from",  # ; DELETE FROM
        r"union\s+select",  # UNION SELECT
        r"exec\s*\(",  # exec(
        r"execute\s*\(",  # execute(
        r"xp_cmdshell",  # SQL Server command execution
        r"--\s*$",  # SQL comment at end
        r"/\*.*\*/",  # SQL comment blocks
    ]
    
    return any(re.search(pattern, query_lower) for pattern in suspicious_patterns)

def is_sql_injection_attempt(line: str) -> bool:
    """
    Detect SQL injection attempts in log lines.
    """
    line_lower = line.lower()
    
    # Common SQL injection indicators
    indicators = [
        "sql injection",
        "union select",
        "' or 1=1",
        '" or 1=1',
        "'; drop table",
        '"; drop table',
        "xp_cmdshell",
        "exec(",
        "execute(",
    ]
    
    return any(indicator in line_lower for indicator in indicators)
