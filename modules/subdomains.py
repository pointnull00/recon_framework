import subprocess
import json
from core.output import save_txt, save_json, debug_log, unique_list
from config.api_keys import CHAOS_KEY, GITHUB_TOKEN
from config.wordlists import DNS_WORDLIST
from config.settings import (
    AMASS_TIMEOUT, AMASS_MAX_DNS_QUERIES, PUREDNS_RESOLVERS,
    SUBFINDER_TIMEOUT, FINDOMAIN_THREADS, CRTSH_TIMEOUT,
    KNOCKPY_TIMEOUT, KNOCKPY_THREADS
)
import requests
import json

# =========================================================
# ⚙️ SAFE COMMAND EXECUTION
# =========================================================
def run_cmd(cmd, timeout=6000):
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.stdout.splitlines()
    except Exception as e:
        debug_log(f"[ERROR] {cmd} → {e}")
        return []


# =========================================================
# 🔍 TOOL WRAPPERS
# =========================================================
def subfinder(domain):
    return run_cmd(f"subfinder -d {domain} -timeout {SUBFINDER_TIMEOUT} -silent")


def assetfinder(domain):
    return run_cmd(f"assetfinder --subs-only {domain}")


def findomain(domain):
    return run_cmd(f"findomain -t {domain} --threads {FINDOMAIN_THREADS} -q")


def chaos(domain):
    # Chaos has no timeout/threads flags, runs as-is
    return run_cmd(f"/home/akram/go/bin/chaos -d {domain} -silent -key {CHAOS_KEY}")


def amass_passive(domain):
    print("[+] Running Amass (Passive - Optimized)")
    # Increased timeout from settings for thorough discovery
    return run_cmd(f"amass enum -passive -norecursive -timeout {AMASS_TIMEOUT} -d {domain} -silent")


def amass_active(domain):
    print("[+] Running Amass (Active Brute-force - Optimized)")
    # Increased timeout and max-dns-queries from settings for better brute-forcing
    return run_cmd(f"amass enum -active -brute -w {DNS_WORDLIST} -timeout {AMASS_TIMEOUT} -max-dns-queries {AMASS_MAX_DNS_QUERIES} -d {domain} -silent")


def subscraper(domain):
    # subscraper has no configurable timeout/threads flags
    return run_cmd(f"python3 /opt/subscraper/subscraper.py -d {domain} -silent")


def github_subdomains(domain):
    # github-subdomains has no configurable timeout/threads flags
    return run_cmd(f"python3 /opt/github-search/github-subdomains.py -d {domain} -t {GITHUB_TOKEN}")




def run_crtsh(domain, debug=False):
    print("[+] Running crt.sh")

    subs = set()
    # Timeout from CRTSH_TIMEOUT setting
    url = f"https://crt.sh/?q=%25.{domain}&output=json"

    try:
        r = requests.get(url, timeout=CRTSH_TIMEOUT)

        if r.status_code != 200:
            raise Exception(f"HTTP {r.status_code}")

        if not r.text.strip():
            raise Exception("Empty response")

        try:
            data = r.json()
            for entry in data:
                name = entry.get("name_value", "")
                for sub in name.split("\n"):
                    if domain in sub:
                        subs.add(sub.strip().replace("*.", ""))
        except:
            # fallback if response is broken (common when large)
            if debug:
                print("[DEBUG] crt.sh returned non-JSON, using fallback parsing")

            for line in r.text.split("\n"):
                if domain in line:
                    # extract anything that looks like a subdomain
                    matches = re.findall(rf"[a-zA-Z0-9.-]+\.{re.escape(domain)}", line)
                    for m in matches:
                        subs.add(m.strip())

        print(f"[+] crtsh: {len(subs)}")
        return list(subs)

    except Exception as e:
        if debug:
            print(f"[DEBUG] [crtsh error] {e}")
        return []

import subprocess
import json
import os
import re

import subprocess
import json
import time
import os


def run_knockpy(domain, paths, debug=False):
    print("[+] Running knockpy")

    output_file = f"{paths['subdomains']}/knockpy.json"

    try:
        # ✅ CLEAN command (NO shell redirection)
        cmd = [
            "knockpy",
            "-d", domain,
            "--recon",
            "--json",
            "--timeout", str(KNOCKPY_TIMEOUT),
            "--threads", str(KNOCKPY_THREADS)
        ]

        # ✅ WRITE DIRECTLY TO FILE
        with open(output_file, "w") as f:
            subprocess.run(
                cmd,
                stdout=f,
                stderr=subprocess.DEVNULL,
                timeout=None
            )

        # ✅ WAIT (VERY IMPORTANT)
        time.sleep(3)

        # ✅ VALIDATE FILE
        if not os.path.exists(output_file):
            if debug:
                print("[DEBUG] knockpy file not created")
            return []

        if os.path.getsize(output_file) < 50:
            if debug:
                print("[DEBUG] knockpy file too small")
            return []

        # ✅ READ FILE
        with open(output_file, "r") as f:
            raw = f.read().strip()

        # DEBUG
        if debug:
            print(f"[DEBUG] knockpy raw size: {len(raw)}")

        # ✅ FIX POSSIBLE GARBAGE (IMPORTANT)
        if not raw.startswith("["):
            raw = raw[raw.find("["):]

        if not raw.endswith("]"):
            raw = raw[:raw.rfind("]") + 1]

        # ✅ PARSE JSON
        data = json.loads(raw)

        subs = set()

        for entry in data:
            if isinstance(entry, dict):
                sub = entry.get("domain")
                if sub and domain in sub:
                    subs.add(sub.strip())

        print(f"[+] knockpy: {len(subs)}")
        return list(subs)

    except Exception as e:
        if debug:
            print(f"[DEBUG] knockpy error: {e}")
        return []
# =========================================================
# 🧬 DNS PERMUTATION & BRUTE FORCE
# =========================================================
import urllib.request
def brute_force_subdomains(subs, domain, paths, debug=False):
    print("[+] Generating DNS permutations & running puredns")
    
    words = ["api", "dev", "staging", "test", "v1", "v2", "admin", "dashboard", "portal", "internal", "mail", "vpn", "cdn"]
    permutations = set()
    
    for sub in subs:
        prefix = sub.replace(f".{domain}", "")
        if prefix == sub or prefix == domain:
            continue
            
        for w in words:
            permutations.add(f"{w}-{prefix}.{domain}")
            permutations.add(f"{prefix}-{w}.{domain}")
            permutations.add(f"{w}.{sub}")
            
    for w in words:
        permutations.add(f"{w}.{domain}")
        
    if not permutations:
        return []
        
    perm_file = f"{paths['subdomains']}/permutations.txt"
    with open(perm_file, "w") as f:
        for p in permutations:
            f.write(p + "\n")
            
    resolvers_file = PUREDNS_RESOLVERS
    if not os.path.exists(resolvers_file):
        try:
            print("[+] Downloading public resolvers for puredns")
            urllib.request.urlretrieve("https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt", resolvers_file)
        except Exception as e:
            if debug: print(f"[DEBUG] Failed to download resolvers: {e}")
            return []
            
    out_file = f"{paths['subdomains']}/puredns.txt"
    cmd = f"/home/akram/go/bin/puredns resolve {perm_file} -r {resolvers_file} -w {out_file} -q"
    
    try:
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.path.exists(out_file):
            with open(out_file, "r") as f:
                valid_subs = [line.strip() for line in f if line.strip()]
            print(f"[+] puredns found {len(valid_subs)} hidden subdomains")
            return valid_subs
    except Exception as e:
        if debug: print(f"[DEBUG] puredns error: {e}")
        
    return []

# =========================================================
# 🧹 CLEANING ENGINE
# =========================================================
def clean_subdomains(subs, domain):
    cleaned = set()

    for sub in subs:
        sub = sub.strip().lower()

        if not sub:
            continue

        if "*" in sub:
            continue

        if domain not in sub:
            continue

        if "@" in sub:
            continue

        cleaned.add(sub)

    return sorted(cleaned)


# =========================================================
# 🧠 MAIN ENUMERATION ENGINE
# =========================================================
def enumerate_subdomains(domain, paths, debug=False):
    print(f"\n[+] Subdomain enumeration: {domain}")

    results = {}

    # ----------------------------
    # ⚡ FAST PASS (quick tools)
    # ----------------------------
    results["subfinder"] = subfinder(domain)
    results["assetfinder"] = assetfinder(domain)
    results["findomain"] = findomain(domain)

    # ----------------------------
    # 🔎 EXTENDED PASS
    # ----------------------------
    results["chaos"] = chaos(domain)
    results["amass_passive"] = amass_passive(domain)
    results["crtsh"] = run_crtsh(domain)
    results["subscraper"] = subscraper(domain)
    results["github"] = github_subdomains(domain)

    # ----------------------------
    # 🧠 CONDITIONAL HEAVY TOOL
    # ----------------------------
    total_fast = sum(len(v) for v in results.values())

    if total_fast < 50:
        print("[+] Running knockpy (low results fallback)")
        results["knockpy"] = run_knockpy(domain, paths, debug)
    else:
        results["knockpy"] = []

    # ----------------------------
    # 💥 HEAVY ACTIVE PASS (Amass Active)
    # ----------------------------
    # We run this after passive to ensure we hit hidden subdomains
    results["amass_active"] = amass_active(domain)

    # ----------------------------
    # 🐞 DEBUG OUTPUT
    # ----------------------------
    if debug:
        for tool, data in results.items():
            save_txt(f"{paths['subdomains']}/{tool}.txt", data)

    # ----------------------------
    # 🔄 MERGE
    # ----------------------------
    all_subs = []
    for tool, data in results.items():
        print(f"[+] {tool}: {len(data)}")
        all_subs.extend(data)

    # ----------------------------
    # 🧹 CLEAN
    # ----------------------------
    final_subs = clean_subdomains(all_subs, domain)

    # ----------------------------
    # 🧬 PERMUTATION (puredns)
    # ----------------------------
    hidden_subs = brute_force_subdomains(final_subs, domain, paths, debug)
    if hidden_subs:
        final_subs = unique_list(final_subs + hidden_subs)
        final_subs = clean_subdomains(final_subs, domain)

    print(f"\n[🔥] FINAL UNIQUE SUBDOMAINS: {len(final_subs)}")

    # ----------------------------
    # 💾 SAVE
    # ----------------------------
    save_txt(f"{paths['subdomains']}/all.txt", final_subs)
    save_json(f"{paths['subdomains']}/all.json", final_subs)

    return final_subs