import sys
import os

# Add project root to path
sys.path.append("/home/akram/Documents/recon_framework")

from modules.js_enum import run_cmd
import time

def test_timeout():
    print("[*] Testing run_cmd timeout...")
    start = time.time()
    # Run a sleep command that exceeds the timeout
    res = run_cmd("sleep 10", timeout=2)
    end = time.time()
    
    duration = end - start
    print(f"[*] Command took {duration:.2f} seconds")
    
    if duration < 5:
        print("[+] SUCCESS: run_cmd timed out correctly.")
    else:
        print("[-] FAILURE: run_cmd did not time out.")

if __name__ == "__main__":
    test_timeout()
