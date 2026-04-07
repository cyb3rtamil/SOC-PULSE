import re
from datetime import datetime
from typing import List, Dict, Any

def parse_backup_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses backup and recovery logs.
    Extracts backup job status, data volumes, duration, and storage locations.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            log_entry = parse_backup_line(line, filename)
            if log_entry:
                logs.append(log_entry)
                
    except Exception as e:
        print(f"Backup log parse error: {e}")
    
    return logs

def parse_backup_line(line: str, filename: str) -> Dict[str, Any]:
    """
    Parse a single backup log line.
    """
    log_data = {
        "source_type": "backup",
        "host": "unknown",
        "severity": "INFO",
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    # Pattern 1: Backup job status
    # Example: "Backup job 'daily-full-backup' completed successfully - 250GB backed up in 2h 15m"
    pattern1 = r'backup\s+job\s+[\'"]?([^\'"]+)[\'"]?\s+(started|completed|failed)(?:\s+(successfully))?(?:\s*[-:]\s*([^-]+))?'
    match = re.search(pattern1, line, re.IGNORECASE)
    if match:
        job_name, status, success, details = match.groups()
        
        is_success = status.lower() == 'completed' and (success or 'success' in line.lower())
        is_failure = status.lower() == 'failed' or 'fail' in line.lower()
        
        log_data['normalized_data'] = {
            'job_name': job_name.strip(),
            'status': status.upper(),
            'success': is_success,
            'details': details.strip() if details else ''
        }
        log_data['message'] = f"Backup job '{job_name}' {status}"
        
        # Extract data size
        size_match = re.search(r'(\d+(?:\.\d+)?)\s*(GB|MB|TB|KB)', line, re.IGNORECASE)
        if size_match:
            size, unit = size_match.groups()
            log_data['normalized_data']['data_size'] = f"{size}{unit.upper()}"
        
        # Extract duration
        duration_match = re.search(r'(\d+)h\s*(\d+)m|(\d+)\s*(?:minutes|mins?|hours?|hrs?)', line, re.IGNORECASE)
        if duration_match:
            log_data['normalized_data']['duration'] = duration_match.group(0)
        
        if is_failure:
            log_data['severity'] = 'CRITICAL'
            log_data['security_category'] = 'backup_failure'
        elif is_success:
            log_data['severity'] = 'INFO'
        
        return log_data
    
    # Pattern 2: Backup started/finished
    # Example: "Full backup started for /data/production at 2026-01-03 02:00:00"
    pattern2 = r'(full|incremental|differential)\s+backup\s+(started|finished|completed)\s+for\s+([^\s]+)'
    match = re.search(pattern2, line, re.IGNORECASE)
    if match:
        backup_type, status, source = match.groups()
        log_data['normalized_data'] = {
            'backup_type': backup_type.upper(),
            'status': status.upper(),
            'source_path': source
        }
        log_data['message'] = f"{backup_type.capitalize()} backup {status} for {source}"
        return log_data
    
    # Pattern 3: Backup errors
    # Example: "ERROR: Backup failed - Unable to access source directory /data/files"
    pattern3 = r'error:\s*backup\s+failed\s*[-:]\s*(.+)'
    match = re.search(pattern3, line, re.IGNORECASE)
    if match:
        error_message = match.group(1)
        log_data['severity'] = 'CRITICAL'
        log_data['security_category'] = 'backup_failure'
        log_data['normalized_data'] = {
            'error': error_message.strip(),
            'failure': True
        }
        log_data['message'] = f"Backup failed: {error_message.strip()}"
        
        # Flag potential ransomware indicators
        if any(keyword in error_message.lower() for keyword in ['encrypted', 'locked', 'access denied', 'permission denied']):
            log_data['severity'] = 'CRITICAL'
            log_data['security_category'] = 'potential_ransomware'
        
        return log_data
    
    # Pattern 4: Files backed up
    # Example: "Backed up 1,250 files (15.5 GB) to /backup/storage/2026-01-03"
    pattern4 = r'backed\s+up\s+([\d,]+)\s+files?\s+\(([\d.]+)\s*([KMGT]B)\)\s+to\s+([^\s]+)'
    match = re.search(pattern4, line, re.IGNORECASE)
    if match:
        file_count, size, unit, destination = match.groups()
        log_data['normalized_data'] = {
            'files_backed_up': file_count.replace(',', ''),
            'data_size': f"{size}{unit.upper()}",
            'destination': destination
        }
        log_data['message'] = f"Backed up {file_count} files ({size}{unit}) to {destination}"
        return log_data
    
    # Pattern 5: Restore operations
    # Example: "Restore operation completed: 500 files restored from backup-2026-01-01"
    pattern5 = r'restore\s+operation\s+(started|completed|failed)(?::\s*([^-]+))?'
    match = re.search(pattern5, line, re.IGNORECASE)
    if match:
        status, details = match.groups()
        log_data['normalized_data'] = {
            'operation': 'RESTORE',
            'status': status.upper(),
            'details': details.strip() if details else ''
        }
        log_data['message'] = f"Restore {status}"
        
        if status.lower() == 'failed':
            log_data['severity'] = 'CRITICAL'
        
        return log_data
    
    # Pattern 6: Backup verification
    # Example: "Backup verification successful - All files verified"
    pattern6 = r'backup\s+verification\s+(successful|failed|completed)'
    match = re.search(pattern6, line, re.IGNORECASE)
    if match:
        result = match.group(1)
        log_data['normalized_data'] = {
            'verification': result.upper(),
            'verified': result.lower() == 'successful'
        }
        log_data['message'] = f"Backup verification {result}"
        
        if result.lower() == 'failed':
            log_data['severity'] = 'WARNING'
            log_data['security_category'] = 'verification_failure'
        
        return log_data
    
    # Pattern 7: Retention policy
    # Example: "Deleted old backup: backup-2025-12-01 (retention policy: 30 days)"
    pattern7 = r'deleted\s+old\s+backup:\s+([^\s(]+)(?:\s+\(retention\s+policy:\s+([^)]+)\))?'
    match = re.search(pattern7, line, re.IGNORECASE)
    if match:
        backup_name, retention = match.groups()
        log_data['normalized_data'] = {
            'operation': 'DELETE_OLD_BACKUP',
            'backup_name': backup_name,
            'retention_policy': retention if retention else 'unknown'
        }
        log_data['message'] = f"Deleted old backup: {backup_name}"
        return log_data
    
    # Pattern 8: Backup schedule
    # Example: "Scheduled backup 'nightly-incremental' will run at 23:00"
    pattern8 = r'scheduled\s+backup\s+[\'"]?([^\'"]+)[\'"]?\s+will\s+run\s+at\s+([^\s]+)'
    match = re.search(pattern8, line, re.IGNORECASE)
    if match:
        job_name, schedule_time = match.groups()
        log_data['normalized_data'] = {
            'job_name': job_name,
            'scheduled_time': schedule_time,
            'scheduled': True
        }
        log_data['message'] = f"Backup scheduled: {job_name} at {schedule_time}"
        return log_data
    
    # Pattern 9: Storage location
    # Example: "Backup destination: /mnt/backup-storage (500GB free)"
    pattern9 = r'backup\s+destination:\s+([^\s(]+)(?:\s+\(([^)]+)\s+free\))?'
    match = re.search(pattern9, line, re.IGNORECASE)
    if match:
        destination, free_space = match.groups()
        log_data['normalized_data'] = {
            'destination': destination,
            'free_space': free_space if free_space else 'unknown'
        }
        log_data['message'] = f"Backup destination: {destination}"
        
        # Warn if low space
        if free_space and any(unit in free_space.upper() for unit in ['MB', 'KB']):
            log_data['severity'] = 'WARNING'
            log_data['message'] += " (Low disk space)"
        
        return log_data
    
    # Detect backup-related keywords
    backup_keywords = ['backup', 'restore', 'snapshot', 'archive']
    if any(keyword in line.lower() for keyword in backup_keywords):
        # Check for failure indicators
        if any(fail in line.lower() for fail in ['failed', 'error', 'unable', 'cannot']):
            log_data['severity'] = 'CRITICAL'
            log_data['security_category'] = 'backup_issue'
    
    return log_data
