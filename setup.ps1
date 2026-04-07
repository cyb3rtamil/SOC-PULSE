# SOC-PULSE Setup Script
# Run this as Administrator to ensure full access

Write-Host "Setting up SOC-PULSE..." -ForegroundColor Cyan

# 1. Create virtual environment
if (!(Test-Path ".venv")) {
    Write-Host "Creating virtual environment..."
    python -m venv .venv
}

# 2. Upgrade pip and install requirements
Write-Host "Installing dependencies..."
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\.venv\Scripts\pip.exe" install -r requirements.txt

# 3. Create necessary directories
if (!(Test-Path "logs")) {
    New-Item -Path "logs" -ItemType Directory
}

if (!(Test-Path "agent_config.json")) {
    Write-Host "Creating default agent_config.json from template..."
    Copy-Item "agent_config.json.example" "agent_config.json"
}

Write-Host "`n✅ SOC-PULSE Installation Complete!" -ForegroundColor Green
Write-Host "🚀 To start the dashboard, run: python run.py" -ForegroundColor Cyan
