from config.tools import WAFW00F, NOMORE403
from core.output import save_txt, unique_list
from core.utils import get_tool_timeout
import os
import re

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
        from core.runner import run_command
        cmd = [WAFW00F, "-a", url]
        res_lines = run_command(cmd, timeout=60)
        output = "\n".join(res_lines)
        
        # Look for "is behind" in the output
        match = re.search(r"is behind (.*)", output)
        if match:
            waf_name = match.group(1).strip()
            print(f"[!] WAF Detected: {waf_name}")
            return waf_name
        
        if "No WAF detected" in output:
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


# =========================================================
# 🔓 403 FORBIDDEN BYPASS MODULE (NOMORE403)
# =========================================================
def run_nomore403(endpoints_403, paths, base_latency=5):
    """
    Runs nomore403 on endpoints returning 403 status code to attempt bypass.
    """
    if not endpoints_403:
        return []
        
    print(f"\n[+] Running 403 Bypass Testing (nomore403) on {len(endpoints_403)} target(s)...")
    med_timeout = get_tool_timeout(base_latency, "medium")
    
    bypassed = []
    from core.runner import run_command
    
    for ep in endpoints_403[:15]:
        try:
            cmd = [NOMORE403, "-u", ep]
            lines = run_command(cmd, timeout=med_timeout, cwd=paths['endpoints'])
            for l in lines:
                l_str = l.strip()
                if "200 OK" in l_str or "302 Found" in l_str or "301 Moved" in l_str:
                    bypassed.append(f"[BYPASS SUCCESS] {ep} -> {l_str}")
        except Exception:
            pass
            
    if bypassed:
        fuzz_403_dir = paths.get('fuzzing_403', paths['fuzzing'])
        save_txt(f"{fuzz_403_dir}/bypassed_403.txt", bypassed)
        print(f"[!] Successfully bypassed 403 restrictions on {len(bypassed)} endpoint(s)!")
    else:
        print("[*] No 403 bypasses achieved.")
        
    return bypassed
