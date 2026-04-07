import uvicorn
import os
import webbrowser
import subprocess
import sys
from threading import Timer

def open_browser():
    webbrowser.open("http://localhost:8001")

if __name__ == "__main__":
    print("🚀 Starting SOC-PULSE...")
    print("🌍 Dashboard: http://localhost:8001")
    print("📂 Logs will be stored in: socpulse_v2.db")
    
    # Open browser after short delay
    Timer(1.5, open_browser).start()
    
    # Start Real-time Agent
    print("🕵️ Starting Real-time Log Collection Agent...")
    subprocess.Popen([sys.executable, "realtime_agent.py"])

    uvicorn.run("backend.main:app", host="0.0.0.0", port=8001, reload=True)
