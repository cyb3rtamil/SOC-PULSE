import time
import subprocess
import os
from datetime import datetime

LOG_FILE = os.path.join(os.path.dirname(__file__), '..', 'logs', 'network.log')
# Ensure path exists
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

print(f"📡 Real Network Capture Started...")
print(f"📝 Writing live connection logs to: {os.path.abspath(LOG_FILE)}")

# Keep track of active connections to detect status changes
# Key: (local_address, foreign_address), Value: state
active_connections = {}

def get_netstat_connections():
    """Run netstat and parse output for active network connections."""
    connections = {}
    try:
        # -n: numerical addresses, -o: owning process ID
        # Using pure Python subprocess to avoid needing external libraries like psutil
        result = subprocess.run(['netstat', '-no'], capture_output=True, text=True)
        lines = result.stdout.splitlines()
        
        for line in lines:
            parts = line.split()
            # Parse TCP lines: TCP LocalAddress ForeignAddress State PID
            if len(parts) >= 5 and parts[0] == 'TCP':
                local = parts[1]
                foreign = parts[2]
                state = parts[3]
                
                # Exclude IPV6 or local loopback noises
                if '[' not in local and '[' not in foreign and foreign != '0.0.0.0:0':
                    connections[(local, foreign)] = state
    except Exception as e:
        print(f"Error running netstat: {e}")
    
    return connections

# Clear the old simulated data
with open(LOG_FILE, 'w', encoding='utf-8') as f:
    f.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} Network capture initialized - monitoring real traffic\n")

while True:
    current_connections = get_netstat_connections()
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_entries = []
    
    # Check for new or state-changed connections
    for conn_key, state in current_connections.items():
        local, foreign = conn_key
        
        # network.py specifically supports 'established'
        if state == 'ESTABLISHED':
            prev_state = active_connections.get(conn_key)
            if prev_state != state:
                log_entries.append(f"{timestamp} Connection established from {local} to {foreign}")
    
    # Check for closed connections
    for conn_key, state in active_connections.items():
        if conn_key not in current_connections:
            local, foreign = conn_key
            # network.py specifically supports 'closed'
            log_entries.append(f"{timestamp} Connection closed from {local} to {foreign}")
            
    # Update active history
    active_connections = current_connections
    
    # Write new logs to the file
    if log_entries:
        try:
            with open(LOG_FILE, 'a', encoding='utf-8') as f:
                for entry in log_entries:
                    f.write(entry + '\n')
                    print(entry) # Print to console as well
        except Exception as e:
            print(f"Failed to write to {LOG_FILE}: {e}")
            
    time.sleep(2) # Poll every 2 seconds matching the main agent
