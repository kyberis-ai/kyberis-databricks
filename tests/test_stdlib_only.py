from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_package_and_client_import_without_third_party_packages():
    code = f"import sys; sys.path[:0] = [{str(ROOT / 'src')!r}, {str(ROOT / 'vendor')!r}]; import kyberis_databricks, kyberis_core"
    subprocess.run([sys.executable, "-I", "-S", "-c", code], check=True)
