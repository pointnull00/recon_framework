import subprocess
import os
from core.output import save_txt, unique_list, debug_log
from config.api_keys import GITHUB_TOKEN
from config.tools import GITHUB_SUBDOMAINS, GITHUB_ENDPOINTS, GITHUB_SECRETS
from core.runner import run_command

# =========================================================
# 🐙 GITHUB RECON MODULE (DEEP DISCOVERY)
# =========================================================

def run_cmd(cmd_list, debug_path=None, timeout=300, cwd=None):
    if not GITHUB_TOKEN or GITHUB_TOKEN == "YOUR_GITHUB_TOKEN":
        if debug_path:
            debug_log("[!] GITHUB_TOKEN is missing or invalid in config/api_keys.py", debug_path)
        return []
    return run_command(cmd_list, timeout=timeout, debug_path=debug_path, cwd=cwd)


def github_subdomains(domain, paths):
    """
    Finds subdomains on GitHub.
    """
    print(f"[+] Running github-subdomains for {domain}")
    cmd = ["python3", GITHUB_SUBDOMAINS, "-d", domain, "-t", GITHUB_TOKEN]
    results = run_cmd(cmd, debug_path=f"{paths['base']}/debug.txt", cwd=paths['subdomains'])
    save_txt(f"{paths['subdomains']}/github_subdomains.txt", results)
    return results


def github_endpoints(domain, paths):
    """
    Finds endpoints/URLs on GitHub.
    """
    print(f"[+] Running github-endpoints for {domain}")
    cmd = ["python3", GITHUB_ENDPOINTS, "-d", domain, "-t", GITHUB_TOKEN]
    results = run_cmd(cmd, debug_path=f"{paths['base']}/debug.txt", cwd=paths['js'])
    save_txt(f"{paths['js']}/github_endpoints.txt", results)
    
    return results


def github_secrets(domain, paths):
    """
    Searches for secrets related to the domain on GitHub.
    """
    print(f"[+] Running github-secrets for {domain}")
    cmd = ["python3", GITHUB_SECRETS, "-s", domain, "-t", GITHUB_TOKEN]
    results = run_cmd(cmd, debug_path=f"{paths['base']}/debug.txt", cwd=paths['js'])
    save_txt(f"{paths['js']}/github_secrets.txt", results)
        
    # 📝 SAVE HUMAN-READABLE REPORT
    with open(f"{paths['js']}/github_report.txt", "w") as f:
        f.write(f"🐙 GITHUB RECON REPORT: {domain}\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"🔑 Secrets Found: {len(results)}\n")
        f.write("-" * 60 + "\n")
        for r in results:
            f.write(f"• {r}\n")
            
    return results
