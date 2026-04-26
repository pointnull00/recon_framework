import sys
import os

# Add the project root to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.notifications import send_notification

if __name__ == "__main__":
    result = send_notification("Hello from Recon Framework")
    print(f"Result: {result}")
