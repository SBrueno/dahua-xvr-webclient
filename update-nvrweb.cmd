@echo off
rem Installs nvrweb-new.exe (if present) and starts nvrweb. Double-click to run.
cd /d "%~dp0"
taskkill /im nvrweb.exe /f >nul 2>&1
for %%G in (go2rtc*.exe) do taskkill /im "%%G" /f >nul 2>&1
timeout /t 1 /nobreak >nul
if exist nvrweb-new.exe (
  move /y nvrweb-new.exe nvrweb.exe >nul && echo nvrweb updated.
)
if exist nvrweb-old.exe del nvrweb-old.exe >nul 2>&1
start "nvrweb" /d "%~dp0" nvrweb.exe
