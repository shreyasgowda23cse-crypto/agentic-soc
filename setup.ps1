$ErrorActionPreference = "Stop"

Write-Host "`n=== AGENTIC SOC SETUP ===" -ForegroundColor Cyan

# 1. Verify project root
if (-not (Test-Path ".\requirements.txt")) {
    throw "requirements.txt not found. Run this script from the project root."
}

# 2. Verify Python
$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    throw "Python was not found. Install Python and add it to PATH."
}

python --version
if ($LASTEXITCODE -ne 0) {
    throw "Python verification failed."
}

# 3. Create virtual environment if missing
$VenvPython = ".\venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating virtual environment..."
    python -m venv venv
    if ($LASTEXITCODE -ne 0) {
        throw "Virtual environment creation failed."
    }
}

# 4. Install project dependencies
Write-Host "`nInstalling dependencies..."
& $VenvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) {
    throw "Pip upgrade failed."
}

& $VenvPython -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    throw "Dependency installation failed."
}

# 5. Create required data directories
$Directories = @(
    "data",
    "data/incidents",
    "data/synthetic"
)

foreach ($Directory in $Directories) {
    New-Item -ItemType Directory -Force -Path $Directory | Out-Null
    Write-Host "Verified directory: $Directory"
}

# 6. Validate installed dependencies
Write-Host "`nChecking dependency consistency..."
& $VenvPython -m pip check
if ($LASTEXITCODE -ne 0) {
    throw "Dependency consistency check failed."
}

# 7. Check optional Ollama availability
Write-Host "`nChecking Ollama..."
try {
    $Ollama = Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -TimeoutSec 5
    Write-Host "Ollama is reachable." -ForegroundColor Green
    $Ollama.models | ForEach-Object {
        Write-Host "Model available: $($_.name)"
    }
}
catch {
    Write-Warning "Ollama is not reachable. Start Ollama before running AI investigations."
}

Write-Host "`n=== SETUP COMPLETED ===" -ForegroundColor Green
