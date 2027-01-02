"""Print two local booleans without exposing vault paths or names."""
import sys
from pathlib import Path
from wispkey_sdk import Client, Error

if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
    sys.exit("expected CLI\nRecovery: wispkey status --help")
try:
    status = Client(Path(sys.argv[1])).status()
except Error as error:
    sys.exit(f"{error}\nRecovery: wispkey doctor")
print(f"Session active = {status.session_active}, proxy running = {status.proxy_running}")
