import xml.etree.ElementTree as ET
from datetime import datetime
from ..normalization import normalize_log

def parse_windows_xml(file_content: bytes):
    """
    Parses exported Windows Event Log XML.
    Note: Real-world XML exports can vary (Event Viewer vs PowerShell).
    This assumes a standard EventList schema.
    """
    logs = []
    try:
        # Wrap in a root element if multiple events exist without root
        # Detect encoding: PowerShell export usually UTF-16, but could be UTF-8
        try:
            xml_str = file_content.decode('utf-16')
        except UnicodeDecodeError:
            try:
                xml_str = file_content.decode('utf-8')
            except UnicodeDecodeError:
                # Fallback to loose decode
                xml_str = file_content.decode('utf-8', errors='ignore')

        xml_str = xml_str.strip()
        
        # Remove BOM if present (happens with UTF-8 sig too sometimes)
        if xml_str.startswith('\ufeff'):
            xml_str = xml_str[1:]
            
        # Ensure single root
        if not xml_str.startswith("<Events>"):
             xml_str = f"<Events>{xml_str}</Events>"
             
        root = ET.fromstring(xml_str)
        
        # Namespace handling is often tricky with Windows Events
        # We'll use a naive approach for this implementation
        ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        
        for event in root.findall('.//ns:Event', ns):
            event_id_elem = event.find('.//ns:System/ns:EventID', ns)
            event_id = event_id_elem.text if event_id_elem is not None else "Unknown"

            time_created = "Unknown"
            time_elem = event.find('.//ns:System/ns:TimeCreated', ns)
            if time_elem is not None:
                time_created = time_elem.attrib.get('SystemTime', "Unknown")

            computer_elem = event.find('.//ns:System/ns:Computer', ns)
            computer = computer_elem.text if computer_elem is not None else "Unknown"

            # Execution Context
            pid = "Unknown"
            tid = "Unknown"
            exec_elem = event.find('.//ns:System/ns:Execution', ns)
            if exec_elem is not None:
                pid = exec_elem.attrib.get('ProcessID', "Unknown")
                tid = exec_elem.attrib.get('ThreadID', "Unknown")

            # Security Context
            user_id = "Unknown"
            sec_elem = event.find('.//ns:System/ns:Security', ns)
            if sec_elem is not None:
                user_id = sec_elem.attrib.get('UserID', "Unknown")
            
            # Action Status (Infer from Keywords or Level)
            action_status = "Unknown"
            keywords_elem = event.find('.//ns:System/ns:Keywords', ns)
            if keywords_elem is not None:
                # Basic check for audit success/failure hex masks could go here
                # For now we'll rely on severity or keyword text if available
                action_status = keywords_elem.text or "Unknown"
            
            # Level/Severity
            level_elem = event.find('.//ns:System/ns:Level', ns)
            level = "INFO"
            if level_elem is not None:
                lvl = level_elem.text
                if lvl == "2": level = "ERROR"
                elif lvl == "3": level = "WARN"
                elif lvl == "4": level = "INFO"
                elif lvl == "0" or lvl == "1": level = "CRITICAL" # LogAlways/Critical

            
            # Data extraction
            data_items = []
            for data in event.findall('.//ns:EventData/ns:Data', ns):
                 if data.text:
                     data_items.append(data.text)
            
            # Format message with proper indentation for readability
            if data_items:
                formatted_data = "\n".join([f"  - {item}" for item in data_items])
                message = f"Windows Event {event_id}:\n{formatted_data}"
            else:
                message = f"Windows Event {event_id} (No Data)"
            
            # Determine meaningful source type (e.g. 'Security', 'System', 'Application')
            channel_elem = event.find('.//ns:System/ns:Channel', ns)
            source_type = "windows_event"
            if channel_elem is not None and channel_elem.text:
                 source_type = channel_elem.text
            
            logs.append({
                "source_type": source_type,
                "event_id": event_id,
                "host": computer,
                "timestamp": datetime.strptime(time_created.split('.')[0], "%Y-%m-%dT%H:%M:%S") if time_created != "Unknown" else datetime.utcnow(),
                "user": user_id,
                "pid": pid,
                "tid": tid,
                "action_status": action_status,
                "severity": level,
                "message": message,
                "raw_content": ET.tostring(event, encoding='unicode'),
                "normalized_data": {"event_data": data_items}
            })
            
    except Exception as e:
        print(f"Windows XML Parse Error: {e}")
        
    return logs
