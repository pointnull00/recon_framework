import subprocess
import json
from core.output import save_txt, save_json, debug_log, unique_list
from config.api_keys import CHAOS_KEY
from config.wordlists import DNS_WORDLIST
from config.settings import (
    AMASS_TIMEOUT, AMASS_MAX_DNS_QUERIES, PUREDNS_RESOLVERS,
    SUBFINDER_TIMEOUT, FINDOMAIN_THREADS, CRTSH_TIMEOUT,
    KNOCKPY_TIMEOUT, KNOCKPY_THREADS
)
import requests
import json
import re
import time
import os
from modules.github_recon import github_subdomains
from core.utils import get_tool_timeout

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
def subfinder(domain, base_latency=5):
    timeout = get_tool_timeout(base_latency, "fast")
    return run_cmd(f"subfinder -d {domain} -timeout {timeout} -silent -all")


def assetfinder(domain):
    return run_cmd(f"assetfinder --subs-only {domain}")


def findomain(domain, base_latency=5):
    # findomain doesn't have a direct timeout flag but we can set it via cmd
    return run_cmd(f"findomain -t {domain} --threads {FINDOMAIN_THREADS} -q")


def chaos(domain):
    # Chaos has no timeout/threads flags, runs as-is
    return run_cmd(f"/home/akram/go/bin/chaos -d {domain} -silent -key {CHAOS_KEY}")


def amass_passive(domain, base_latency=5):
    print("[+] Running Amass (Passive - Optimized)")
    timeout = get_tool_timeout(base_latency, "deep") # Amass is deep
    return run_cmd(f"amass enum -passive -norecursive -timeout {timeout} -d {domain} -silent")


def amass_active(domain, base_latency=5):
    print("[+] Running Amass (Active Brute-force - Optimized)")
    timeout = get_tool_timeout(base_latency, "deep")
    return run_cmd(f"amass enum -active -brute -w {DNS_WORDLIST} -timeout {timeout} -max-dns-queries {AMASS_MAX_DNS_QUERIES} -d {domain} -silent")


def subscraper(domain):
    # subscraper has no configurable timeout/threads flags
    return run_cmd(f"python3 /opt/subscraper/subscraper.py -d {domain} -silent")






def run_crtsh(domain, base_latency=5, debug=False):
    print("[+] Running crt.sh")

    subs = set()
    # Deep timeout for crt.sh as it often hangs
    timeout = get_tool_timeout(base_latency, "deep")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"

    try:
        r = requests.get(url, timeout=timeout)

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



def run_knockpy(domain, paths, base_latency=5, debug=False):
    print("[+] Running knockpy")

    output_file = f"{paths['subdomains']}/knockpy.json"

    try:
        timeout = get_tool_timeout(base_latency, "heavy")
        # ✅ CLEAN command (NO shell redirection)
        cmd = [
            "knockpy",
            "-d", domain,
            "--recon",
            "--json",
            "--timeout", str(timeout),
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

        if not raw:
            return []

        # ✅ ROBUST JSON EXTRACTION
        start_chars = [raw.find("["), raw.find("{")]
        start_idx = min([i for i in start_chars if i != -1] or [0])
        
        end_chars = [raw.rfind("]"), raw.rfind("}")]
        end_idx = max([i for i in end_chars if i != -1] or [len(raw)])
        
        raw = raw[start_idx:end_idx + 1]

        # ✅ PARSE JSON
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        subs = set()

        # ✅ HANDLE BOTH LIST AND DICT (v9 behavior)
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict):
                    sub = entry.get("domain")
                    if sub and domain in sub:
                        subs.add(sub.strip())
        elif isinstance(data, dict):
            sub = data.get("domain")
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
    print("[+] Generating DNS permutations (Advanced Mode)")
    
    # 📝 MASSIVE HIGH-PROBABILITY KEYWORDS (250+)
    words = [
        # --- Core & Common ---
        "api", "dev", "staging", "test", "v1", "v2", "admin", "dashboard", "portal", "internal", 
        "mail", "vpn", "cdn", "sso", "auth", "login", "register", "signup", "shop", "store", 
        "blog", "news", "support", "help", "docs", "devops", "k8s", "docker", "jenkins", "git", 
        "gitlab", "github", "jira", "confluence", "slack", "discord", "zoom", "teams", "meet",
        
        # --- Infrastructure & Cloud ---
        "cloud", "storage", "s3", "bucket", "assets", "static", "img", "media", "video", "stream", 
        "aws", "azure", "gcp", "do", "linode", "vultr", "heroku", "vercel", "netlify", "cloudflare", 
        "fastly", "akamai", "bastion", "jump", "ssh", "gateway", "lb", "proxy", "edge", "k8s",
        "kubernetes", "cluster", "node", "pod", "registry", "helm", "terraform", "ansible",
        
        # --- Environments ---
        "prod", "production", "uat", "qa", "demo", "sandbox", "beta", "alpha", "old", "new", 
        "legacy", "backup", "archive", "preprod", "nonprod", "stg", "stg1", "stg2", "dev1", "dev2",
        "local", "localhost", "site", "web", "www2", "www3", "pub", "public", "priv", "private",
        
        # --- Database & Tech ---
        "sql", "db", "database", "redis", "elastic", "mongo", "pg", "mysql", "vault", "vault-api", 
        "prometheus", "grafana", "kibana", "log", "logs", "monitor", "status", "health", "check", 
        "callback", "webhook", "secure", "ssm", "secret", "private", "corp", "office", "intra", 
        "intranet", "search", "index", "cache", "broker", "queue", "mq", "kafka", "rabbit",
        
        # --- Regional ---
        "us", "uk", "eu", "asia", "jp", "de", "fr", "ca", "au", "br", "in", "cn", "east", "west",
        "north", "south", "central", "dc", "region", "zone", "cluster1", "cluster2",
        
        # --- Departmental & Business ---
        "hr", "finance", "legal", "sales", "marketing", "pr", "rnd", "engineering", "ops", "tech",
        "corp", "enterprise", "partner", "affiliate", "customer", "client", "service", "billing", 
        "pay", "payment", "stripe", "paypal", "checkout", "cart", "order", "invoice", "hrportal",
        
        # --- Communication & Security ---
        "mailer", "sendgrid", "mailgun", "mfa", "imap", "pop3", "smtp", "owa", "autodiscover", 
        "sip", "voip", "mobile", "ios", "android", "m", "api-gateway", "microservice", "auth-api", 
        "user-api", "soc", "siem", "splunk", "okta", "duo", "sentinel", "crowdstrike", "qualys", 
        "nessus", "nexpose", "firewall", "vpn1", "vpn2", "fortigate", "cisco", "anyconnect"
    ]
    
    permutations = set()
    
    # 🧠 SMART PERMUTATION LOGIC
    for sub in subs:
        prefix = sub.replace(f".{domain}", "")
        if prefix == sub or prefix == domain:
            continue
            
        for w in words:
            # Hyphenated (e.g., api-dev.target.com)
            permutations.add(f"{w}-{prefix}.{domain}")
            permutations.add(f"{prefix}-{w}.{domain}")
            
            # Nested (e.g., api.dev.target.com)
            permutations.add(f"{w}.{sub}")
            permutations.add(f"{sub}.{w}")
            
            # Concatenated (e.g., apidev.target.com)
            permutations.add(f"{w}{prefix}.{domain}")
            permutations.add(f"{prefix}{w}.{domain}")
            
        # Numeric increments (e.g., api1, api-01)
        for i in range(1, 4):
            permutations.add(f"{prefix}{i}.{domain}")
            permutations.add(f"{prefix}-0{i}.{domain}")

    # Add base words to domain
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
    # puredns resolve with silence and quiet mode
    cmd = f"/home/akram/go/bin/puredns resolve {perm_file} -r {resolvers_file} -w {out_file} -q"
    
    try:
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.path.exists(out_file):
            with open(out_file, "r") as f:
                valid_subs = [line.strip() for line in f if line.strip() and domain in line]
            print(f"[+] puredns found {len(valid_subs)} hidden subdomains via permutations")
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
def enumerate_subdomains(domain, paths, debug=False, base_latency=5):
    print(f"\n[+] Subdomain enumeration: {domain}")

    results = {}

    # ----------------------------
    # ⚡ FAST PASS (quick tools)
    # ----------------------------
    results["subfinder"] = subfinder(domain, base_latency=base_latency)
    results["assetfinder"] = assetfinder(domain)
    results["findomain"] = findomain(domain, base_latency=base_latency)

    # ----------------------------
    # 🔎 EXTENDED PASS
    # ----------------------------
    results["chaos"] = chaos(domain)
    results["amass_passive"] = amass_passive(domain, base_latency=base_latency)
    results["crtsh"] = run_crtsh(domain, base_latency=base_latency)
    results["subscraper"] = subscraper(domain)
    results["github"] = github_subdomains(domain)

    # ----------------------------
    # 🧠 CONDITIONAL HEAVY TOOL
    # ----------------------------
    total_fast = sum(len(v) for v in results.values())

    if total_fast < 50:
        print("[+] Running knockpy (low results fallback)")
        results["knockpy"] = run_knockpy(domain, paths, base_latency=base_latency, debug=debug)
    else:
        results["knockpy"] = []

    # ----------------------------
    # 💥 HEAVY ACTIVE PASS (Amass Active)
    # ----------------------------
    # We run this after passive to ensure we hit hidden subdomains
    results["amass_active"] = amass_active(domain, base_latency=base_latency)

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

    # (Removed redundant print as main.py handles the summary)

    # ----------------------------
    # 💾 SAVE
    # ----------------------------
    save_txt(f"{paths['subdomains']}/all.txt", final_subs)
    save_json(f"{paths['subdomains']}/all.json", final_subs)

    return final_subs