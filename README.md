# 🩺 SOC-PULSE: Enterprise Security Operations Dashboard

SOC-PULSE is a lightweight, offline-first Security Operations Center (SOC) tool designed for real-time log analysis, threat detection, and security visualization on Windows environments.

![Dashboard Preview](frontend/css/style.css) <!-- Just a placeholder reference to trigger aesthetics -->

## 🚀 Quick Start (Windows)

### 1. Prerequisites
- **Python 3.9+**: [Download Python](https://www.python.org/downloads/)
- **PowerShell**: Administrator privileges recommended for real-time log collection.

### 2. Installation
Open a PowerShell terminal in the project directory and run:

```powershell
# Create and set up the virtual environment
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Running the Application
To launch the dashboard and start the real-time collection agent:

```powershell
python run.py
```
The dashboard will automatically open at `http://localhost:8001`.

---

## 🛠️ Key Features

- **Real-Time Monitoring**: Automatically tails Windows Event Logs (Security, System, Application, PowerShell, Defender, Task Scheduler).
- **Threat Detection Engine**: Scans logs against a built-in rule engine (MITRE ATT&CK aligned).
- **Offline Analysis**: All data is stored locally in a high-performance SQLite database.
- **Log Search & Filtering**: Advanced filtering by source type, severity, and full-text search.
- **Live Stream**: WebSocket-powered live view of incoming security events.

---

## 📁 Project Structure

- `backend/`: FastAPI server, database models, and log ingestion logic.
- `frontend/`: Modern dashboard interface (HTML/CSS/JS).
- `rules/`: Detection rule definitions in JSON format.
- `realtime_agent.py`: Background agent that collects logs from the OS.
- `run.py`: Main entry point to start all services.

---

## 🛡️ Security Note
SOC-PULSE is designed to be run locally. For production environments, ensure your local network is secured and the dashboard port is not exposed to the public internet without proper authentication middleware.

---

Developed for **Advanced Security Operations**.
