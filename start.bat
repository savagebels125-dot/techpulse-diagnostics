@echo off
title TechPulse Diagnostics
cd /d "%~dp0"
echo Starting TechPulse Diagnostics on http://127.0.0.1:3456 ...
start "" http://127.0.0.1:3456
node server.js
pause
