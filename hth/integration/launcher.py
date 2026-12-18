"""Build the shared Windows launcher without relying on the working directory."""

import sys
from pathlib import Path


def interpreter_path() -> Path:
    interpreter = Path(sys.executable)
    windowless = interpreter.with_name("pythonw.exe")
    return windowless if windowless.is_file() else interpreter


def command_prefix() -> str:
    script = Path(__file__).resolve().parents[2] / "run_hth.py"
    return f'"{interpreter_path()}" "{script}"'
