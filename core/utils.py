import os
import requests
import time
import shutil
from config.settings import HTTPX_TIMEOUT, AMASS_TIMEOUT
from config.tools import REQUIRED_TOOLS

def is_valid_subdomain(subdomain, target_domain):
    """
    Checks if subdomain is equal to target_domain or is a strict subdomain of target_domain (e.g. sub.target.com).
    Prevents false positives like 'app.linde-mh.com' or 'bakamh.com' matching target 'mh.com'.
    """
    if not subdomain or not target_domain:
        return False
    sub = str(subdomain).strip().lower()
    target = str(target_domain).strip().lower().lstrip(".")
    
    # Strip protocols, credentials, ports, paths
    if "://" in sub:
        sub = sub.split("://", 1)[1]
    sub = sub.split("/")[0]
    if "@" in sub:
        sub = sub.split("@")[-1]
    sub = sub.split(":")[0]
    
    # Strip leading wildcards (*.sub.domain.com -> sub.domain.com)
    if sub.startswith("*."):
        sub = sub[2:]
    elif sub.startswith("*"):
        sub = sub[1:].lstrip(".")

    return sub == target or sub.endswith("." + target)

def validate_tools():
    """
    Checks if all required tools are available and executable.
    Returns a list of missing tools.
    """
    missing = []
    for tool in REQUIRED_TOOLS:
        # Check if it's an absolute path or in the system PATH
        if not shutil.which(tool):
            missing.append(tool)
    
    return missing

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

def get_tool_timeout(base_latency, tool_type="medium", item_count=1):
    """
    Returns an ultra-safe, tool-specific timeout based on target responsiveness.
    Always returns values in SECONDS.
    """
    # Categorized multipliers and balanced buffers
    configs = {
        "fast":   {"multiplier": 2, "buffer": 30},   # subfinder, assetfinder (Very quick)
        "medium": {"multiplier": 3, "buffer": 60},   # httpx, getJS, probing (Standard)
        "heavy":  {"multiplier": 5, "buffer": 300},  # katana, gospider, arjun (Heavy lifting)
        "deep":   {"multiplier": 8, "buffer": 900}   # nuclei, xnLinkFinder (Deep scans)
    }
    
    cfg = configs.get(tool_type, configs["medium"])
    
    # Base timeout calculation
    base_timeout = (base_latency * cfg["multiplier"]) + cfg["buffer"]
    
    # Scaling factor for batch tools (e.g. Katana running on multiple targets)
    # Each additional item adds a small percentage of the base timeout
    scaling_multiplier = 1 + (max(0, item_count - 1) * 0.05) # +5% per extra item
    
    timeout = base_timeout * scaling_multiplier
    
    # Floor to ensure minimum execution time
    floor = 60 if tool_type in ["heavy", "deep"] else 30
    
    return int(max(floor, timeout))

def get_amass_timeout(base_latency, is_active=False):
    """
    Returns Amass timeout in MINUTES based on settings.py.
    """
    # Use the global setting as the base, but add 10 mins if it's an active/brute scan
    base_timeout = AMASS_TIMEOUT
    if is_active:
        base_timeout += 10
        
    return int(base_timeout)

def get_api_timeout(base_latency):
    """
    Returns a tight timeout for simple web API calls (like crt.sh).
    """
    return int(max(10, min(60, (base_latency * 2) + 15)))