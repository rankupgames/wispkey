"""Read a reviewed scope and submit one request without receiving the response body."""
import sys
from wispkey_sdk import main

sys.exit(main(sys.argv[1:], example=True))
