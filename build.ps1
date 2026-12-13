# Build a standalone rdpw.exe (Windows)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m pip install --upgrade pip
python -m pip install -e . pyinstaller

pyinstaller --noconfirm --onefile --name rdpw `
    --add-data "rdpw/data;rdpw/data" `
    launcher.py

Write-Host ""
Write-Host "Listo: dist\rdpw.exe" -ForegroundColor Green
