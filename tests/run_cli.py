"""Run plutio-cli.py in-process with the API pointed at a local mock server.

Usage: python tests/run_cli.py <mock-base-url> [cli args...]
The base URL is set on the class from here, never through the environment or argv of the real
CLI, so nothing outside a test can redirect credentials elsewhere.
"""
import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "plutio-cli.py"

spec = importlib.util.spec_from_file_location("plutio_cli", SCRIPT)
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

base = sys.argv[1].rstrip("/")
cli.PlutioAPI.BASE_URL = base
cli.PlutioAPI.OAUTH_ENDPOINT = base + "/oauth/token"
sys.argv = [str(SCRIPT)] + sys.argv[2:]
cli.main()
