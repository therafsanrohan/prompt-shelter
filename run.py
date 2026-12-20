"""Bootstrap a private environment and launch Prompt Shelter on this computer."""

import os
from pathlib import Path
import subprocess
import sys
import venv


def main() -> None:
    if sys.version_info < (3, 11):
        raise SystemExit("Use Python 3.11 or later. Python 3.12 is recommended.")
    os.chdir(Path(__file__).resolve().parent)
    env = Path(".venv")
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.is_file():
        print("Creating the project environment...", flush=True)
        venv.create(env, with_pip=True)
    subprocess.run(
        [python, "-m", "pip", "install", "--disable-pip-version-check", "--quiet", "-r", "requirements.txt"],
        check=True,
    )
    print("Open http://127.0.0.1:8501 in your browser. Press Ctrl+C to stop.", flush=True)
    os.execv(str(python), [str(python), "-m", "streamlit", "run", "app.py", "--server.address=127.0.0.1"])


if __name__ == "__main__":
    main()
