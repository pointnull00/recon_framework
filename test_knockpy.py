import sys
import os
sys.path.append("/home/akram/Documents/recon_framework")

from modules.subdomains import run_knockpy
import config.tools
import config.wordlists

paths = {
    'subdomains': '/home/akram/Documents/recon_framework/test_data',
    'base': '/home/akram/Documents/recon_framework/test_data'
}
os.makedirs(paths['subdomains'], exist_ok=True)

domain = "hackerone.com"

print("--- Testing knockpy ---")
# Using debug=True to see more info
res = run_knockpy(domain, paths, base_latency=2, debug=True)
print(f"knockpy output subs: {res}")
