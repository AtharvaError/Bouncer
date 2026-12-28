"""Starts the Aegis Agent demo. The first run sets itself up, which needs internet.

Windows: double-click start.bat        Mac or Linux: python3 start.py
"""
import os
import subprocess
import sys
import venv
from pathlib import Path

HERE = Path(__file__).resolve().parent
PYTHON = HERE / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def main() -> int:
    if sys.version_info < (3, 11):
        print(f"Aegis Agent needs Python 3.11 or newer. This is {sys.version.split()[0]}.\n"
              "Get it from https://www.python.org/downloads/")
        return 1
    # Also repairs a setup that was closed halfway.
    if not PYTHON.exists() or subprocess.run([PYTHON, "-m", "pip", "--version"],
                                             capture_output=True).returncode:
        print("First run: setting up. This takes about a minute.", flush=True)
        try:
            venv.create(HERE / ".venv", clear=True, with_pip=True)
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"Could not set up Python: {error}\n"
                  "On Ubuntu or Debian, run: sudo apt install python3-venv")
            return 1
    ready = subprocess.run([PYTHON, "-c", "import agentshield.showcase"], cwd=HERE.parent,
                           capture_output=True).returncode == 0
    if not ready:
        print("Installing...", flush=True)
        if subprocess.run([PYTHON, "-m", "pip", "install", "-q", "--disable-pip-version-check",
                           "-e", str(HERE)]).returncode:
            print("Installing failed. Check your internet connection and try again.")
            return 1
    try:
        return subprocess.run([PYTHON, "-m", "agentshield.showcase", *sys.argv[1:]], cwd=HERE).returncode
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
