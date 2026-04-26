import subprocess
import re
import json

# =========================================================
# 🛡️ WAF DETECTOR MODULE (SMART SAFETY)
# =========================================================

def detect_waf(url):
    """
    Runs wafw00f on a single target to detect WAF presence.
    Returns the WAF name or None.
    """
    print(f"[?] Checking for WAF on {url}")
    
    try:
        # Run wafw00f and capture output
        cmd = f"wafw00f {url}"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
        
        # Look for "is behind" in the output
        # Example: [+] The site https://google.com is behind Google Cloud WAF
        match = re.search(r"is behind (.*)", result.stdout)
        if match:
            waf_name = match.group(1).strip()
            print(f"[!] WAF Detected: {waf_name}")
            return waf_name
        
        if "No WAF detected" in result.stdout:
            return None
            
        return None
    except Exception as e:
        # print(f"[-] WAF check error for {url}: {e}")
        return None


def get_safety_profile(targets, limit=5):
    """
    Checks a sample of targets and returns a global safety recommendation.
    """
    print(f"\n[+] Analyzing safety profile for top {min(len(targets), limit)} targets...")
    
    waf_count = 0
    detected_wafs = set()
    
    # Only check a sample to save time
    sample = targets[:limit]
    
    for t in sample:
        waf = detect_waf(t)
        if waf:
            waf_count += 1
            detected_wafs.add(waf)
            
    # Calculate risk level
    waf_ratio = waf_count / len(sample) if sample else 0
    
    profile = {
        "waf_ratio": waf_ratio,
        "wafs": list(detected_wafs),
        "recommendation": "aggressive"
    }
    
    if waf_ratio >= 0.5:
        profile["recommendation"] = "safe"
    elif waf_ratio > 0:
        profile["recommendation"] = "balanced"
        
    print(f"[+] Safety profile analysis complete. Risk level: {profile['recommendation'].upper()}")
    if detected_wafs:
        print(f"[+] Detected WAF types: {', '.join(detected_wafs)}")
        
    return profile
