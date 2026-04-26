import os
import requests
import time
from config.settings import HTTPX_TIMEOUT

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path)


def get_output_paths(domain):
    base = f"output/{domain}"
    paths = {
        "base": base,
        "js": f"{base}/js",
        "params": f"{base}/params",
        "fuzz": f"{base}/fuzz"
    }

    for p in paths.values():
        ensure_dir(p)

    return paths

def get_dynamic_timeout(target_url):
    """
    Measures latency to a target and returns a recommended base timeout.
    """
    print(f"[*] Measuring target responsiveness for {target_url}...")
    try:
        start = time.time()
        # Fast HEAD request to check latency
        r = requests.head(target_url, timeout=10, allow_redirects=True)
        latency = time.time() - start
        
        # Calculate a conservative base latency (clamped)
        base_latency = max(2, min(10, int(latency)))
        
        print(f"    → Measured Latency: {latency:.2f}s | Base Latency Set: {base_latency}s")
        return base_latency
    except Exception as e:
        print(f"    [!] Responsive check failed, using safe base: 5s")
        return 5

def get_tool_timeout(base_latency, tool_type="medium"):
    """
    Returns an ultra-safe, tool-specific timeout based on target responsiveness.
    """
    # Categorized multipliers and generous buffers for maximum reliability
    configs = {
        "fast":   {"multiplier": 2, "buffer": 25},  # gau, waybackurls, subjs (Fast but safe)
        "medium": {"multiplier": 3, "buffer": 40},  # httpx, getJS, probing (Standard)
        "heavy":  {"multiplier": 5, "buffer": 80},  # katana, gospider, arjun (Heavy lifting)
        "deep":   {"multiplier": 10, "buffer": 240} # xnLinkFinder, nuclei, crt.sh (Deep mining)
    }
    
    cfg = configs.get(tool_type, configs["medium"])
    timeout = (base_latency * cfg["multiplier"]) + cfg["buffer"]
    
    return timeout