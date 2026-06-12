if (Test-Path ".venv\\Scripts\\Activate.ps1") {
  Write-Output "Activating virtualenv..."
  & ".\\.venv\\Scripts\\Activate.ps1"
  python App.py
} else {
  Write-Output "Virtual environment not found. Run:"
  Write-Output "python -m venv .venv"
  Write-Output ".\\.venv\\Scripts\\Activate.ps1"
}
