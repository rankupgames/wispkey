"""Print two local booleans without exposing vault paths or names."""
import sys
from pathlib import Path
from wispkey_sdk import Client, Error

try:
    status = Client(Path(sys.argv[1])).status()
except Error as error:
    sys.exit(str(error))
print(f"Session active = {status.session_active}, proxy running = {status.proxy_running}")
