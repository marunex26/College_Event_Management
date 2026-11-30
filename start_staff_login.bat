@echo off
title CampVerse - Staff Portal Login
set PYTHONDONTWRITEBYTECODE=1
cd /d "%~dp0"
python run_app.py /staff-login
pause
