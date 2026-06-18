import sys
import os

# Add project to path
path = '/home/shreyash/osint-threat-dashboard'
if path not in sys.path:
    sys.path.insert(0, path)

# Load environment variables from .env if present
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(path, '.env'))
except Exception:
    pass

from app import app as application
