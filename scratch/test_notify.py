import sys
import os

# Add the project root to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.notifications import notify_scan_start

if __name__ == "__main__":
    domain = "test.com"
    print(f"Testing notification for {domain}...")
    result = notify_scan_start(domain)
    print(f"Result: {result}")
