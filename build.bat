@echo off
rem Builds dist\3DS Decryptor.exe (single file, no console window).
cd /d "%~dp0"
if not exist .venv (
  python -m venv .venv
  .venv\Scripts\python -m pip install -r requirements.txt
)
if not exist icon.ico .venv\Scripts\python make_icon.py
.venv\Scripts\pyinstaller --noconfirm --clean --onefile --windowed --name "3DS Decryptor" ^
  --icon icon.ico --add-data "icon.ico;." ^
  --add-binary "vendor\7zip\7z.exe;7zip" --add-binary "vendor\7zip\7z.dll;7zip" --add-data "vendor\7zip\License.txt;7zip" ^
  --collect-all customtkinter --collect-all tkinterdnd2 app.py
