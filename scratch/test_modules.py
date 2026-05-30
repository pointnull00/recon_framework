import sys
import os

# Add the parent directory to sys.path so we can import the modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.output import create_output_structure
from modules.js_enum import run_js_enum
from modules.js_filter import run_js_filter
from modules.param_discovery import run_param_discovery

def test_workflow():
    domain = "example.com" # A typical bug bounty domain that has JS
    targets = ["https://example.com"] # Limit to one target to keep the test fast
    
    # Create test output directory
    output_dir = "/home/akram/Documents/recon_framework/scratch/test_output"
    
    print(f"[*] Setting up test environment for domain: {domain}")
    paths = create_output_structure(domain, output_dir)
    
    print("\n" + "="*50)
    print("🚀 PHASE 1: Testing js_enum.py")
    print("="*50)
    # We pass extra_js as an empty list or small list to test if merging works
    try:
        js_files, endpoints, secrets, js_subs = run_js_enum(
            domain, targets, paths, base_latency=2, extra_js=["https://example.com/dummy.js"]
        )
        print(f"\n[✔] js_enum finished successfully!")
        print(f"    - JS Files: {len(js_files)}")
        print(f"    - Endpoints: {len(endpoints)}")
        print(f"    - Secrets: {len(secrets)}")
        print(f"    - Subdomains: {len(js_subs)}")
    except Exception as e:
        print(f"\n[✘] js_enum failed: {e}")
        return

    print("\n" + "="*50)
    print("🚀 PHASE 2: Testing js_filter.py")
    print("="*50)
    try:
        # We will inject some garbage and high-risk endpoints to test filtering
        test_js = js_files + ["https://code.jquery.com/jquery.min.js"]
        test_endpoints = endpoints + ["/api/v1/admin/debug", "/assets/style.css"]
        
        clean_js, high_js, clean_endpoints, high_ep = run_js_filter(domain, test_js, test_endpoints, paths)
        print(f"\n[✔] js_filter finished successfully!")
        print(f"    - Clean JS: {len(clean_js)} (Expected to drop jquery)")
        print(f"    - High Value JS: {len(high_js)}")
        print(f"    - Clean Endpoints: {len(clean_endpoints)}")
        print(f"    - High Risk Endpoints: {len(high_ep)}")
    except Exception as e:
        print(f"\n[✘] js_filter failed: {e}")
        return

    print("\n" + "="*50)
    print("🚀 PHASE 3: Testing param_discovery.py")
    print("="*50)
    try:
        # Use limited endpoints to avoid long fuzzing times in test
        limited_endpoints = clean_endpoints[:5] + ["https://example.com/api/v1/users?id=1"]
        all_params, scored_params = run_param_discovery(domain, limited_endpoints, targets, paths, base_latency=2)
        print(f"\n[✔] param_discovery finished successfully!")
        print(f"    - Discovered Params: {len(all_params)}")
        print(f"    - Scored Endpoints: {len(scored_params)}")
    except Exception as e:
        print(f"\n[✘] param_discovery failed: {e}")
        return

    print("\n" + "="*50)
    print("✅ All modules tested successfully!")
    print("="*50)

if __name__ == "__main__":
    test_workflow()
