import subprocess
import os
from core.output import save_txt, unique_list
from config.api_keys import GITHUB_TOKEN

# =========================================================
# 🐙 GITHUB RECON MODULE (DEEP DISCOVERY)
# =========================================================

def run_cmd(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout.splitlines()
    except Exception:
        return []


def github_subdomains(domain):
    """
    Finds subdomains on GitHub.
    """
    print(f"[+] Running github-subdomains for {domain}")
    cmd = f"python3 /opt/github-search/github-subdomains.py -d {domain} -t {GITHUB_TOKEN}"
    return run_cmd(cmd)


def github_endpoints(domain, paths):
    """
    Finds endpoints/URLs on GitHub.
    """
    print(f"[+] Running github-endpoints for {domain}")
    cmd = f"python3 /opt/github-search/github-endpoints.py -d {domain} -t {GITHUB_TOKEN}"
    results = run_cmd(cmd)
    save_txt(f"{paths['js']}/github_endpoints.txt", results)
    
    return results


def github_secrets(domain, paths):
    """
    Searches for secrets related to the domain on GitHub.
    """
    print(f"[+] Running github-secrets for {domain}")
    # We use -q to search for the domain name in code
    cmd = f"python3 /opt/github-search/github-secrets.py -s {domain} -t {GITHUB_TOKEN}"
    results = run_cmd(cmd)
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
