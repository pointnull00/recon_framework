import sys
import os
import shutil

# Include workspace root in PATH
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from modules.crawler import _run_waymore, run_url_collection

# Construct a mock paths structure
paths = {
    "base": os.path.abspath("test_data"),
    "endpoints": os.path.abspath("test_data/endpoints")
}

# Create temp directories
os.makedirs(paths["endpoints"], exist_ok=True)

print("[*] Running _run_waymore test...")
try:
    # We will test waymore against a lightweight target domain or check if it starts and runs successfully
    urls = _run_waymore("example.com", paths, base_latency=2)
    print(f"[+] Success! waymore returned {len(urls)} URLs")
    
    # Check if the output file is saved
    out_file = f"{paths['endpoints']}/waymore_raw.txt"
    if os.path.exists(out_file):
        print(f"[+] Output file written successfully: {out_file} (size: {os.path.getsize(out_file)} bytes)")
    else:
        print("[-] Error: Output file not created")
except Exception as e:
    print(f"[-] Test failed with exception: {e}")
finally:
    # Cleanup mock directory
    if os.path.exists("test_data"):
        shutil.rmtree("test_data")
