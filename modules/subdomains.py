import subprocess
import json
from core.output import save_txt, save_json, debug_log, unique_list
from config.api_keys import CHAOS_KEY
from config.wordlists import DNS_WORDLIST
from config.settings import (
    AMASS_TIMEOUT, AMASS_MAX_DNS_QUERIES, PUREDNS_RESOLVERS, PUREDNS_RATE_LIMIT,
    SUBFINDER_TIMEOUT, FINDOMAIN_THREADS, CRTSH_TIMEOUT,
    KNOCKPY_TIMEOUT, KNOCKPY_THREADS
)
import requests
import re
import time
import os
from modules.github_recon import github_subdomains
from core.utils import get_tool_timeout, get_amass_timeout, get_api_timeout
from config.tools import (
    SUBFINDER, ASSETFINDER, FINDOMAIN, CHAOS, AMASS, 
    SUBSCRAPER, KNOCKPY, PUREDNS, DNSX
)
from core.runner import run_command

# =========================================================
# ⚙️ SAFE COMMAND EXECUTION
# =========================================================



# =========================================================
# 🔍 TOOL WRAPPERS
# =========================================================
def subfinder(domain, paths, base_latency=5):
    timeout = SUBFINDER_TIMEOUT
    res = run_command([SUBFINDER, "-d", domain, "-timeout", str(timeout), "-silent", "-all"], timeout=timeout + 60, cwd=paths['subdomains'])
    save_txt(f"{paths['subdomains']}/subfinder_raw.txt", res)
    return res


def assetfinder(domain, paths):
    res = run_command([ASSETFINDER, "--subs-only", domain], cwd=paths['subdomains'])
    save_txt(f"{paths['subdomains']}/assetfinder_raw.txt", res)
    return res


def findomain(domain, paths, base_latency=5):
    res = run_command([FINDOMAIN, "-t", domain, "-q"], cwd=paths['subdomains'])
    save_txt(f"{paths['subdomains']}/findomain_raw.txt", res)
    return res


def chaos(domain, paths):
    res = run_command([CHAOS, "-d", domain, "-silent", "-key", CHAOS_KEY], cwd=paths['subdomains'])
    save_txt(f"{paths['subdomains']}/chaos_raw.txt", res)
    return res


def amass_passive(domain, paths, base_latency=5):
    print("[+] Running Amass (Passive - Optimized)")
    timeout_mins = get_amass_timeout(base_latency, is_active=False)
    amass_dir = f"{paths['subdomains']}/amass_db_passive"
    cmd_enum = [AMASS, "enum", "-d", domain, "-timeout", str(timeout_mins), "-silent", "-dir", amass_dir]
    run_command(cmd_enum, timeout=(timeout_mins * 60) + 60, cwd=paths['subdomains'])
    
    cmd_subs = [AMASS, "subs", "-names", "-d", domain, "-dir", amass_dir]
    res = run_command(cmd_subs, timeout=60, cwd=paths['subdomains'])
    
    # Filter out Amass v5 empty response message
    if res and any("No names were discovered" in line for line in res):
        res = []
        
    save_txt(f"{paths['subdomains']}/amass_passive_raw.txt", res)
    return res


def amass_active(domain, paths, base_latency=5):
    print("[+] Running Amass (Active Brute-force - Optimized)")
    timeout_mins = get_amass_timeout(base_latency, is_active=True)
    w_flag = f"-w {DNS_WORDLIST}" if os.path.exists(DNS_WORDLIST) else ""
    amass_dir = f"{paths['subdomains']}/amass_db_active"
    
    cmd_enum = [AMASS, "enum", "-active", "-brute", "-timeout", str(timeout_mins), "-d", domain, "-silent", "-dir", amass_dir]
    if w_flag:
        cmd_enum.insert(4, "-w")
        cmd_enum.insert(5, DNS_WORDLIST)
        
    run_command(cmd_enum, timeout=timeout_mins * 60 + 60, cwd=paths['subdomains'])
    
    cmd_subs = [AMASS, "subs", "-names", "-d", domain, "-dir", amass_dir]
    res = run_command(cmd_subs, timeout=60, cwd=paths['subdomains'])
    
    # Filter out Amass v5 empty response message
    if res and any("No names were discovered" in line for line in res):
        res = []
        
    save_txt(f"{paths['subdomains']}/amass_active_raw.txt", res)
    return res


def subscraper(domain, paths):
    res = run_command(["python3", SUBSCRAPER, "-d", domain, "-silent"], cwd=paths['subdomains'])
    save_txt(f"{paths['subdomains']}/subscraper_raw.txt", res)
    return res

def run_dnsx(domain, paths, base_latency=5):
    print("[+] Running dnsx (Active Brute-force)")
    timeout = get_tool_timeout(base_latency, "heavy")
    w_flag = f"-w {DNS_WORDLIST}" if os.path.exists(DNS_WORDLIST) else ""
    if not w_flag:
        return []
    safe_timeout = timeout * 3
    cmd = [DNSX, "-d", domain, "-w", DNS_WORDLIST, "-t", "200", "-silent"]
    
    # Use resolvers if available to speed up and avoid local rate limits
    if os.path.exists(PUREDNS_RESOLVERS):
        cmd.extend(["-r", PUREDNS_RESOLVERS])
        
    res = run_command(cmd, timeout=safe_timeout, cwd=paths['subdomains'])
    save_txt(f"{paths['subdomains']}/dnsx_raw.txt", res)
    return res






def run_crtsh(domain, paths, base_latency=5, debug=False):
    print("[+] Running crt.sh")

    subs = set()
    # Specialized tight timeout for API calls
    timeout = get_api_timeout(base_latency)
    # Professional User-Agent to avoid crt.sh blocks
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36'
    }
    url = f"https://crt.sh/?q=%25.{domain}&output=json"

    try:
        # Increase timeout and add retry logic for crt.sh
        for attempt in range(2):
            try:
                r = requests.get(url, headers=headers, timeout=CRTSH_TIMEOUT)
                if r.status_code == 200:
                    break
                time.sleep(2)
            except:
                if attempt == 1: raise
                time.sleep(5)

        if r.status_code != 200:
            print(f"[!] crt.sh HTTP {r.status_code} for {domain}")
            return []

        # Log a snippet of the response to see if it's a block page
        if debug:
            print(f"[DEBUG] crt.sh response snippet: {r.text[:100]}")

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
        save_txt(f"{paths['subdomains']}/crtsh_raw.txt", list(subs))
        return list(subs)

    except Exception as e:
        if debug:
            print(f"[DEBUG] [crtsh error] {e}")
        return []



def run_knockpy(domain, paths, base_latency=5, debug=False):
    print("[+] Running knockpy")

    output_file = f"{paths['subdomains']}/knockpy.json"

    try:
        timeout = max(KNOCKPY_TIMEOUT, get_tool_timeout(base_latency, "heavy"))  # Use setting as floor
        # ✅ CLEAN command (NO shell redirection)
        cmd = [
            KNOCKPY,
            "-d", domain,
            "--recon",
            "--json",
            "--timeout", str(timeout),
            "--threads", str(KNOCKPY_THREADS)
        ]

        # ✅ RUN WITH run_command to ensure proper environment
        res = run_command(cmd, timeout=timeout * 2, cwd=paths['subdomains'])
        
        # knockpy saves to a file by itself if it didn't crash, but we want to be sure
        if not os.path.exists(output_file) and res:
            save_txt(output_file, res)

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
            
            # Nested (e.g., dev.api.target.com and api.dev.target.com)
            permutations.add(f"{w}.{sub}")
            permutations.add(f"{prefix}.{w}.{domain}")
            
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
        
    perm_file = os.path.abspath(f"{paths['subdomains']}/permutations.txt")
    with open(perm_file, "w") as f:
        for p in permutations:
            f.write(p + "\n")
            
    resolvers_file = PUREDNS_RESOLVERS
    if not os.path.exists(resolvers_file):
        try:
            print("[+] Downloading public resolvers for puredns")
            os.makedirs(os.path.dirname(resolvers_file), exist_ok=True)
            urllib.request.urlretrieve("https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt", resolvers_file)
        except Exception as e:
            if debug: print(f"[DEBUG] Failed to download resolvers: {e}")
            return []
            
    out_file = os.path.abspath(f"{paths['subdomains']}/puredns.txt")
    # puredns resolve with silence, quiet mode, and strict rate limiting
    cmd = [PUREDNS, "resolve", perm_file, "-r", resolvers_file, "-w", out_file, "-q", "-l", str(PUREDNS_RATE_LIMIT)]
    
    try:
        # Give it a safe timeout, as millions of permutations could otherwise hang
        run_command(cmd, timeout=3600)
        if os.path.exists(out_file):
            with open(out_file, "r") as f:
                valid_subs = [line.strip() for line in f if line.strip() and domain in line]
            print(f"[+] puredns found {len(valid_subs)} hidden subdomains via permutations")
            save_txt(f"{paths['subdomains']}/puredns_raw.txt", valid_subs)
            return valid_subs
    except Exception as e:
        if debug: print(f"[DEBUG] puredns error: {e}")
        
    return []

def filter_wildcards(subs, domain, paths, debug=False):
    print("\n[+] Filtering wildcard records & resolving active subdomains (puredns)")
    if not subs:
        return []
        
    resolvers_file = PUREDNS_RESOLVERS
    if not os.path.exists(resolvers_file):
        try:
            print("[+] Downloading public resolvers for puredns")
            os.makedirs(os.path.dirname(resolvers_file), exist_ok=True)
            urllib.request.urlretrieve("https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt", resolvers_file)
        except Exception as e:
            if debug: print(f"[DEBUG] Failed to download resolvers: {e}")
            return subs
            
    input_file = os.path.abspath(f"{paths['subdomains']}/pre_filter.txt")
    out_file = os.path.abspath(f"{paths['subdomains']}/resolved_clean.txt")
    save_txt(input_file, subs)
    
    cmd = [PUREDNS, "resolve", input_file, "-r", resolvers_file, "-w", out_file, "-q", "-l", str(PUREDNS_RATE_LIMIT)]
    try:
        run_command(cmd, timeout=3600)
        if os.path.exists(out_file):
            with open(out_file, "r") as f:
                valid = [line.strip() for line in f if line.strip() and domain in line]
            print(f"[+] Wildcard filtering removed {len(subs) - len(valid)} dead/fake subdomains")
            return valid
    except Exception as e:
        if debug: print(f"[DEBUG] puredns wildcard filter error: {e}")
        
    return subs

# =========================================================
# 🧹 CLEANING ENGINE
# =========================================================
def clean_subdomains(subs, domain):
    cleaned = set()
    
    # Strict FQDN regex
    fqdn_regex = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")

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
            
        if not fqdn_regex.match(sub):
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
    results["subfinder"] = subfinder(domain, paths, base_latency=base_latency)
    results["assetfinder"] = assetfinder(domain, paths)
    results["findomain"] = findomain(domain, paths, base_latency=base_latency)

    # ----------------------------
    # 🔎 EXTENDED PASS
    # ----------------------------
    results["chaos"] = chaos(domain, paths)
    results["amass_passive"] = amass_passive(domain, paths, base_latency=base_latency)
    results["crtsh"] = run_crtsh(domain, paths=paths, base_latency=base_latency)
    results["subscraper"] = subscraper(domain, paths)
    results["github"] = github_subdomains(domain, paths)

    # ----------------------------
    # 🧠 KNOCKPY
    # ----------------------------
    results["knockpy"] = run_knockpy(domain, paths, base_latency=base_latency, debug=debug)

    # ----------------------------
    # 💥 HEAVY ACTIVE PASS (Amass Active)
    # ----------------------------
    # We run this after passive to ensure we hit hidden subdomains
    results["amass_active"] = amass_active(domain, paths, base_latency=base_latency)
    results["dnsx"] = run_dnsx(domain, paths, base_latency=base_latency)

    # ----------------------------
    # 📝 SAVE INDIVIDUAL TOOL RESULTS (MANDATORY)
    # ----------------------------
    for tool, data in results.items():
        if data:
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
    # 🛡️ WILDCARD FILTERING
    # ----------------------------
    final_subs = filter_wildcards(final_subs, domain, paths, debug)

    # ----------------------------
    # 🧬 PERMUTATION (puredns)
    # ----------------------------
    hidden_subs = brute_force_subdomains(final_subs, domain, paths, debug)
    if hidden_subs:
        final_subs = unique_list(final_subs + hidden_subs)
        final_subs = clean_subdomains(final_subs, domain)

    # ----------------------------
    # 💾 SAVE
    # ----------------------------
    save_txt(f"{paths['subdomains']}/all.txt", final_subs)
    save_json(f"{paths['subdomains']}/all.json", final_subs)

    return final_subs