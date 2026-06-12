@echo off
if exist .venv\Scripts\activate.bat (
  call .venv\Scripts\activate.bat
  python App.py
) else (
  echo Virtual environment not found. Create one with:
  echo python -m venv .venv
  echo then run: .venv\Scripts\activate.bat
)
