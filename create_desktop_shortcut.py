"""
Desktop Shortcut Generator for CampVerse
Creates Windows Desktop shortcuts (.lnk, .url) and batch launchers on the Desktop.
"""

import os
import sys
import subprocess

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
PYTHON_EXE = sys.executable
RUN_APP_PY = os.path.join(PROJECT_DIR, "run_app.py")

# Detect Windows Desktop path (handling OneDrive Desktop or local Desktop)
def get_desktop_path():
    desktop = os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop")
    if not os.path.exists(desktop):
        desktop = os.path.join(os.path.expanduser("~"), "Desktop")
    return desktop


def create_shortcut():
    desktop_dir = get_desktop_path()
    print(f"📁 Target Desktop Folder: {desktop_dir}")

    # 1. Create Main App Windows .lnk Shortcut
    shortcut_lnk = os.path.join(desktop_dir, "CampVerse.lnk")
    staff_lnk = os.path.join(desktop_dir, "CampVerse_Staff_Portal.lnk")
    
    ps_command = f"""
    $ws = New-Object -ComObject WScript.Shell;

    $s1 = $ws.CreateShortcut('{shortcut_lnk}');
    $s1.TargetPath = '{PYTHON_EXE}';
    $s1.Arguments = '"{RUN_APP_PY}"';
    $s1.WorkingDirectory = '{PROJECT_DIR}';
    $s1.Description = 'CampVerse - College Events Management System';
    $s1.Save();

    $s2 = $ws.CreateShortcut('{staff_lnk}');
    $s2.TargetPath = '{PYTHON_EXE}';
    $s2.Arguments = '"{RUN_APP_PY}" /staff-login';
    $s2.WorkingDirectory = '{PROJECT_DIR}';
    $s2.Description = 'CampVerse - Staff Portal (Coordinator & Admin Login)';
    $s2.Save();
    """
    
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", ps_command], check=True)
        print(f"✅ Desktop Main Shortcut Created: {shortcut_lnk}")
        print(f"✅ Desktop Staff Shortcut Created: {staff_lnk}")
    except Exception as e:
        print(f"Note creating .lnk shortcut: {e}")

    # 2. Create Direct Desktop URL link to Staff Portal
    staff_url_path = os.path.join(desktop_dir, "CampVerse_Staff_Login.url")
    url_content = "[InternetShortcut]\nURL=http://127.0.0.1:5000/staff-login\n"
    try:
        with open(staff_url_path, "w", encoding="utf-8") as f:
            f.write(url_content)
        print(f"✅ Desktop Web Shortcut Created: {staff_url_path}")
    except Exception as e:
        print(f"Note creating .url shortcut: {e}")

    # 3. Create handy Desktop Batch Launchers
    bat_path = os.path.join(desktop_dir, "Start_CampVerse.bat")
    bat_content = f"""@echo off
title CampVerse - College Events Management System
set PYTHONDONTWRITEBYTECODE=1
cd /d "{PROJECT_DIR}"
"{PYTHON_EXE}" "{RUN_APP_PY}"
pause
"""
    try:
        with open(bat_path, "w", encoding="utf-8") as f:
            f.write(bat_content)
        print(f"✅ Desktop Batch Launcher Created: {bat_path}")
    except Exception as e:
        print(f"Note creating .bat launcher: {e}")

    staff_bat_path = os.path.join(desktop_dir, "Start_Staff_Login.bat")
    staff_bat_content = f"""@echo off
title CampVerse - Staff Portal Login
set PYTHONDONTWRITEBYTECODE=1
cd /d "{PROJECT_DIR}"
"{PYTHON_EXE}" "{RUN_APP_PY}" /staff-login
pause
"""
    try:
        with open(staff_bat_path, "w", encoding="utf-8") as f:
            f.write(staff_bat_content)
        print(f"✅ Desktop Staff Batch Launcher Created: {staff_bat_path}")
    except Exception as e:
        print(f"Note creating staff .bat launcher: {e}")

    # 4. Create local start files in the project directory as well
    local_bat = os.path.join(PROJECT_DIR, "start_campverse.bat")
    with open(local_bat, "w", encoding="utf-8") as f:
        f.write(bat_content)
    print(f"✅ Local Project Launcher Created: {local_bat}")


if __name__ == "__main__":
    create_shortcut()
