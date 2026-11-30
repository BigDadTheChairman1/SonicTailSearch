@echo off
rem SonicTailSearch launcher - double-click to start the engine and open it.
cd /d %~dp0
start /min "SonicTailSearch Server" python tailscale_search.py
timeout /t 2 /nobreak >nul
for /f %%i in ('tailscale ip -4') do set TSIP=%%i
if "%TSIP%"=="" set TSIP=127.0.0.1
start http://%TSIP%:8088
