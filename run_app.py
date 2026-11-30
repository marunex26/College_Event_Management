"""
CampVerse Application Launcher
Launches the Flask backend server and automatically opens the application in your default browser.
"""

import os
import sys
import time
import socket
import threading
import webbrowser

# Ensure working directory is this project directory
PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(PROJECT_DIR)
sys.path.insert(0, PROJECT_DIR)


def open_browser_when_ready(host="127.0.0.1", port=5000, timeout=30):
    """Poll until the server is actually listening, then open the browser."""
    route = sys.argv[1] if len(sys.argv) > 1 else ""
    if route and not route.startswith("/"):
        route = "/" + route
    target_url = f"http://{host}:{port}{route}"

    start_time = time.time()
    opened = False
    while time.time() - start_time < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                time.sleep(0.3)
                print(f"\n🌐 CampVerse is live! Opening browser: {target_url}\n")
                webbrowser.open(target_url)
                opened = True
                break
        except (OSError, ConnectionRefusedError):
            time.sleep(0.4)

    if not opened:
        print(f"\n⚠️ Note: Could not confirm server active on http://{host}:{port} within {timeout}s.")


if __name__ == "__main__":
    print("\n" + "=" * 65)
    print("        🚀 CampVerse - College Events Management System")
    print("=" * 65)
    print(f"📁 Working Directory : {PROJECT_DIR}")
    print(f"🌐 Application URL   : http://127.0.0.1:5000")
    print(f"🛑 To Stop Server    : Press Ctrl + C or close this console window")
    print("=" * 65 + "\n")

    # Start browser opener in background thread that waits for the server to be ready
    threading.Thread(target=open_browser_when_ready, daemon=True).start()

    try:
        from app import app
        # Run Flask server
        app.run(host="127.0.0.1", port=5000, debug=False)
    except KeyboardInterrupt:
        print("\n🛑 CampVerse server stopped cleanly.")
    except Exception as e:
        print(f"\n❌ Error starting application: {e}")
        input("\nPress Enter to exit...")
