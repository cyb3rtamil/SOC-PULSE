# How to Run SOC-PULSE Manually

> [!IMPORTANT]
> For first-time installation and quick start, please refer to the [README.md](README.md) file.

## Prerequisites
- Windows OS (for log collection)
- Python 3.9+ installed
- PowerShell (Run as Administrator recommended for full log access)

## Step 1: Export Logs
We use a PowerShell script to export your local Windows Event keys to XML format, which the tool can ingest.

1. Open PowerShell as Administrator.
2. Navigate to the project directory:
   ```powershell
   cd path\to\soc-pulse
   ```
3. Run the export script:
   ```powershell
   .\export_xml.ps1
   ```
   *This will create a `log_exports` directory (or similar, depending on your config) containing XML files.*

## Step 2: Import Logs into Database
Now, we parse the exported XML files and load them into the local SQLite database (`socpulse_v2.db`).

1. In your terminal (CMD or PowerShell), run:
   ```bash
   python import_real_data.py
   ```
2. Type `yes` when prompted to confirm erasing old data and importing new logs.

## Step 3: Start the Application
Finally, start the web server to view the dashboard.

1. Run the main script:
   ```bash
   python run.py
   ```
2. The dashboard should automatically open in your default browser at `http://localhost:8001`.
   *If it doesn't, manually visit that URL.*

## Troubleshooting
- **Missing Logs?** Ensure you ran `export_xml.ps1` as Administrator. Some logs (like Security or Defender) require high privileges.
- **Database Errors?** If you see database errors, you can delete `socpulse_v2.db` and re-run Step 2.
- **Port In Use?** If port 8001 is taken, edit `run.py` to change the port number.
