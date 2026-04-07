import re
from datetime import datetime
from typing import List, Dict, Any

def parse_network_log(file_content: bytes, filename: str = "unknown") -> List[Dict[str, Any]]:
    """
    Parses network device logs from switches, routers, firewalls, and IDS.
    Supports common formats: Cisco, Palo Alto, pfSense, generic syslog.
    """
    logs = []
    
    try:
        content = file_content.decode('utf-8')
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            log_entry = parse_network_line(line, filename)
            if log_entry:
                logs.append(log_entry)
                
    except Exception as e:
        print(f"Network log parse error: {e}")
    
    return logs

def parse_network_line(line: str, filename: str) -> Dict[str, Any]:
    """
    Parse a single network log line.
    Extracts source/dest IPs, ports, protocols, and actions.
    """
    log_data = {
        "source_type": "network",
        "host": "unknown",
        "severity": "INFO",
        "message": line,
        "raw_content": line,
        "normalized_data": {}
    }
    
    # Pattern 1: Firewall allow/deny
    # Example: "DENY TCP 203.0.113.5:4444 -> 192.168.1.10:445"
    pattern1 = r'(ALLOW|DENY|ACCEPT|DROP|REJECT)\s+(\w+)\s+([0-9.]+):(\d+)\s*->\s*([0-9.]+):(\d+)'
    match = re.search(pattern1, line, re.IGNORECASE)
    if match:
        action, protocol, src_ip, src_port, dst_ip, dst_port = match.groups()
        log_data['normalized_data'] = {
            'action': action.upper(),
            'protocol': protocol.upper(),
            'source_ip': src_ip,
            'source_port': src_port,
            'destination_ip': dst_ip,
            'destination_port': dst_port
        }
        log_data['message'] = f"{action.upper()} {protocol.upper()}: {src_ip}:{src_port} -> {dst_ip}:{dst_port}"
        log_data['severity'] = 'WARNING' if action.upper() in ['DENY', 'DROP', 'REJECT'] else 'INFO'
        
        # Flag suspicious ports
        suspicious_ports = ['4444', '1337', '31337', '6667', '12345']
        if src_port in suspicious_ports or dst_port in suspicious_ports:
            log_data['severity'] = 'CRITICAL'
            log_data['security_category'] = 'suspicious_port'
        
        return log_data
    
    # Pattern 2: Connection state
    # Example: "Connection established from 10.0.0.5 to 8.8.8.8:53"
    pattern2 = r'connection\s+(established|closed|terminated|failed)\s+from\s+([0-9.]+)(?::(\d+))?\s+to\s+([0-9.]+):(\d+)'
    match = re.search(pattern2, line, re.IGNORECASE)
    if match:
        state, src_ip, src_port, dst_ip, dst_port = match.groups()
        log_data['normalized_data'] = {
            'connection_state': state.upper(),
            'source_ip': src_ip,
            'source_port': src_port if src_port else 'unknown',
            'destination_ip': dst_ip,
            'destination_port': dst_port
        }
        log_data['message'] = f"Connection {state}: {src_ip} -> {dst_ip}:{dst_port}"
        return log_data
    
    # Pattern 3: Cisco-style ACL
    # Example: "%SEC-6-IPACCESSLOGP: list 101 denied tcp 192.168.1.5(1234) -> 10.0.0.1(80)"
    pattern3 = r'list\s+(\d+)\s+(denied|permitted)\s+(\w+)\s+([0-9.]+)\((\d+)\)\s*->\s*([0-9.]+)\((\d+)\)'
    match = re.search(pattern3, line, re.IGNORECASE)
    if match:
        acl_num, action, protocol, src_ip, src_port, dst_ip, dst_port = match.groups()
        log_data['normalized_data'] = {
            'acl_number': acl_num,
            'action': action.upper(),
            'protocol': protocol.upper(),
            'source_ip': src_ip,
            'source_port': src_port,
            'destination_ip': dst_ip,
            'destination_port': dst_port
        }
        log_data['message'] = f"ACL {acl_num} {action}: {protocol.upper()} {src_ip}:{src_port} -> {dst_ip}:{dst_port}"
        log_data['severity'] = 'WARNING' if action.lower() == 'denied' else 'INFO'
        return log_data
    
    # Pattern 4: Port scan detection
    # Example: "Port scan detected from 203.0.113.100 targeting 192.168.1.0/24"
    pattern4 = r'port\s+scan\s+detected\s+from\s+([0-9.]+)(?:\s+targeting\s+([^\s]+))?'
    match = re.search(pattern4, line, re.IGNORECASE)
    if match:
        source_ip, target = match.groups()
        log_data['severity'] = 'CRITICAL'
        log_data['security_category'] = 'port_scan'
        log_data['normalized_data'] = {
            'attack_type': 'port_scan',
            'source_ip': source_ip,
            'target': target if target else 'unknown'
        }
        log_data['message'] = f"Port scan detected from {source_ip}"
        return log_data
    
    # Pattern 5: DDoS/flood detection
    # Example: "SYN flood detected from 198.51.100.50"
    pattern5 = r'(syn\s+flood|ddos|dos\s+attack|flood)\s+detected\s+from\s+([0-9.]+)'
    match = re.search(pattern5, line, re.IGNORECASE)
    if match:
        attack_type, source_ip = match.groups()
        log_data['severity'] = 'CRITICAL'
        log_data['security_category'] = 'ddos_attack'
        log_data['normalized_data'] = {
            'attack_type': attack_type.strip().replace(' ', '_'),
            'source_ip': source_ip
        }
        log_data['message'] = f"{attack_type.upper()} from {source_ip}"
        return log_data
    
    # Pattern 6: Interface status
    # Example: "Interface GigabitEthernet0/1 changed state to down"
    pattern6 = r'interface\s+([^\s]+)\s+(?:changed\s+state\s+to|is)\s+(up|down)'
    match = re.search(pattern6, line, re.IGNORECASE)
    if match:
        interface, state = match.groups()
        log_data['normalized_data'] = {
            'interface': interface,
            'state': state.upper()
        }
        log_data['severity'] = 'WARNING' if state.lower() == 'down' else 'INFO'
        log_data['message'] = f"Interface {interface} is {state.upper()}"
        return log_data
    
    # Pattern 7: VPN connection
    # Example: "VPN tunnel established with peer 203.0.113.1"
    pattern7 = r'vpn\s+tunnel\s+(established|terminated|failed)\s+with\s+peer\s+([0-9.]+)'
    match = re.search(pattern7, line, re.IGNORECASE)
    if match:
        state, peer_ip = match.groups()
        log_data['normalized_data'] = {
            'vpn_state': state.upper(),
            'peer_ip': peer_ip
        }
        log_data['severity'] = 'WARNING' if state.lower() == 'failed' else 'INFO'
        log_data['message'] = f"VPN tunnel {state} with {peer_ip}"
        return log_data
    
    # Extract all IP addresses for context
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ips = re.findall(ip_pattern, line)
    if ips and not log_data['normalized_data']:
        log_data['normalized_data']['ip_addresses'] = ips
    
    # Extract device hostname if present
    hostname_pattern = r'^([a-zA-Z0-9-]+)\s+[%:]'
    match = re.match(hostname_pattern, line)
    if match:
        log_data['host'] = match.group(1)
    
    return log_data
