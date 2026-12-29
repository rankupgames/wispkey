"""Read a reviewed scope and submit one request without receiving the response body."""
import sys
from pathlib import Path
from wispkey_sdk import Client, Error, Probe

try:
    scope = Probe.read(Path(sys.argv[2]), sys.argv[3])
    receipt = Client(Path(sys.argv[1])).probe(scope)
except Error as error:
    sys.exit(str(error))
print(receipt.request_id, receipt.outcome, receipt.http_status)
sys.exit(0 if receipt.outcome == "released" and 200 <= receipt.http_status < 300 else 1)
