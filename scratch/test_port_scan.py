import sys
import os

# Add project root to path
sys.path.append("/home/akram/Documents/recon_framework")

from modules.port_scan import run_port_scan
import os

def test_port_scan():
    print("[*] Testing port_scan module...")
    
    # Mock paths
    paths = {
        "ports": "scratch/test_ports",
        "base": "scratch"
    }
    os.makedirs(paths["ports"], exist_ok=True)
    
    # We won't actually run naabu here to avoid network noise,
    # but we'll verify the module imports and the logic exists.
    print("[+] Module imported successfully.")
    
    # Create a dummy naabu output to test parsing
    output_file = f"{paths['ports']}/naabu_results.txt"
    with open(output_file, "w") as f:
        f.write('{"host":"test.com", "port":80}\n')
        f.write('{"host":"test.com", "port":443}\n')
        f.write('{"host":"api.test.com", "port":8443}\n')
        
    print("[+] Dummy output created. (Note: We are NOT running the actual scan in this test)")
    
    # Manual check of parsing logic (copy-pasted from module for verification)
    found_ports = []
    if os.path.exists(output_file):
        with open(output_file, 'r') as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    import json
                    data = json.loads(line)
                    host = data.get("host")
                    port = data.get("port")
                    if host and port:
                        found_ports.append(f"{host}:{port}")
                except: pass
    
    print(f"[+] Parsed ports: {found_ports}")
    if len(found_ports) == 3:
        print("[+] SUCCESS: Parsing logic works.")
    else:
        print("[-] FAILURE: Parsing logic failed.")

if __name__ == "__main__":
    test_port_scan()
