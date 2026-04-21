import subprocess
import re
import json
import tempfile
import os
from concurrent.futures import ThreadPoolExecutor
from core.output import save_txt, save_json, unique_list, filter_scope, debug_log
from core.scoring import score_js
from config.settings import (
    KATANA_THREADS, 
    KATANA_DEPTH, 
    GOSPIDER_DEPTH, 
    JSLUICE_THREADS,
    HTTPX_THREADS,
    HTTPX_TIMEOUT,
    GAU_THREADS,
    XNLINKFINDER_TIMEOUT,
    XNLINKFINDER_DEPTH
)

# =========================================================
# 🛡️ DEEP REGEX PATTERNS (SECRETS)
# =========================================================
REGEX_PATTERNS = {
    "Google API Key": r"AIza[0-9A-Za-z-_]{35}",
    "Firebase URL": r"https://[a-z0-9.-]+\.firebaseio\.com",
    "Amazon AWS Access Key ID": r"AKIA[0-9A-Z]{16}",
    "Amazon MWS Auth Token": r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    "Amazon AWS Secret Access Key": r"amzn\.aws\.secret\.[0-9a-f]{40}",
    "Slack Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
    "GitHub Personal Access Token": r"ghp_[a-zA-Z0-9]{36}",
    "Stripe API Key": r"sk_live_[0-9a-zA-Z]{24}",
    "Generic Secret": r"(?i)(key|secret|token|password|auth|api_key|access_key)[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9-_]{16,})[\"']",
    "Bearer Token": r"Bearer\s+[a-zA-Z0-9\-\._\~\+\/]+",
    "IP Address": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
}


# =========================================================
# 🔧 RUN COMMAND
# =========================================================
def run_cmd(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout.splitlines()
    except:
        return []


# =========================================================
# 🌐 PASSIVE URL COLLECTION
# =========================================================
def collect_urls(domain):
    print("[+] Collecting URLs (gau, waybackurls)")

    urls = []
    # gau with threads from settings
    urls += run_cmd(f"/home/akram/go/bin/gau {domain} --threads {GAU_THREADS}")
    # waybackurls doesn't have many flags but it's passive and fast
    urls += run_cmd(f"/home/akram/go/bin/waybackurls {domain}")

    return unique_list(urls)


# =========================================================
# 🕷️ ACTIVE CRAWLING
# =========================================================
def crawl_targets(targets):
    print("[+] Crawling targets (katana, gospider)")

    urls = []

    for t in targets:
        # Optimized katana for JS discovery
        urls += run_cmd(f"/home/akram/go/bin/katana -u {t} -jc -kf all -c {KATANA_THREADS} -d {KATANA_DEPTH} -silent")
        # Fixed gospider
        urls += run_cmd(f"gospider -s {t} --depth {GOSPIDER_DEPTH} --no-redirect")

    return unique_list(urls)


# =========================================================
# 📦 EXTRACT JS FILES
# =========================================================
def extract_js(urls):
    print("[+] Extracting JS files")
    js_files = []
    for u in urls:
        if ".js" in u:
            js_files.append(u.split("?")[0])

    return unique_list(js_files)


# =========================================================
# 📥 DOWNLOAD JS FILES (FOR ANALYSIS)
# =========================================================
def download_js_files(js_urls, download_path):
    print(f"[+] Downloading {len(js_urls)} JS files for analysis...")
    
    if not js_urls:
        return
        
    os.makedirs(download_path, exist_ok=True)
    
    # Save URLs to a temp file for httpx
    fd, tmp_urls = tempfile.mkstemp()
    with os.fdopen(fd, 'w') as f:
        for url in js_urls:
            f.write(f"{url}\n")
            
    try:
        # httpx -sr (save response) -srd (save response directory)
        cmd = f"/home/akram/go/bin/httpx -l {tmp_urls} -sr -srd {download_path} -silent -threads {HTTPX_THREADS} -timeout {HTTPX_TIMEOUT}"
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        if os.path.exists(tmp_urls):
            os.remove(tmp_urls)


# =========================================================
# 🔗 ENDPOINT EXTRACTION (SMART)
# =========================================================
def extract_endpoints(download_path):
    print("[+] Extracting endpoints from downloaded JS (jsluice)")
    
    if not os.path.exists(download_path) or not os.listdir(download_path):
        return [], {}

    endpoints_map = {} # endpoint -> source_file
    
    def process_file(f_path):
        local_map = {}
        try:
            cmd = f"/home/akram/go/bin/jsluice urls -c 1 {f_path}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            for line in result.stdout.splitlines():
                if not line.strip(): continue
                data = json.loads(line)
                url = data.get("url")
                if url:
                    if url not in local_map:
                        local_map[url] = []
                    rel_path = os.path.relpath(f_path, download_path)
                    if rel_path not in local_map[url]:
                        local_map[url].append(rel_path)
        except:
            pass
        return local_map

    try:
        files = []
        for root, _, filenames in os.walk(download_path):
            for f in filenames:
                files.append(os.path.join(root, f))

        # Use ThreadPoolExecutor for high-speed parallel processing
        with ThreadPoolExecutor(max_workers=JSLUICE_THREADS) as executor:
            results = list(executor.map(process_file, files))

        # Merge results
        for res in results:
            for url, paths in res.items():
                if url not in endpoints_map:
                    endpoints_map[url] = []
                endpoints_map[url].extend(paths)
                endpoints_map[url] = list(set(endpoints_map[url]))

    except Exception as e:
        print(f"[-] Error in extract_endpoints: {e}")

    return list(endpoints_map.keys()), endpoints_map


# =========================================================
# 🔑 SECRET DETECTION (LIGHT)
# =========================================================
def detect_secrets(download_path):
    print("[+] Detecting secrets in downloaded JS (jsluice + Deep Regex)")
    
    if not os.path.exists(download_path) or not os.listdir(download_path):
        return [], {}

    secrets_map = {}
    
    def scan_file(f_path):
        local_secrets = {}
        rel_path = os.path.relpath(f_path, download_path)
        
        # 1. jsluice
        try:
            cmd = f"/home/akram/go/bin/jsluice secrets -c 1 {f_path}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            for line in result.stdout.splitlines():
                if not line.strip(): continue
                data = json.loads(line)
                secret = f"{data.get('kind')}: {data.get('data')}"
                if secret not in local_secrets:
                    local_secrets[secret] = []
                local_secrets[secret].append(rel_path)
        except:
            pass

        # 2. Deep Regex
        try:
            with open(f_path, 'r', errors='ignore') as f:
                content = f.read()
                for name, pattern in REGEX_PATTERNS.items():
                    matches = re.findall(pattern, content)
                    for m in matches:
                        if isinstance(m, tuple): m = m[1]
                        found = f"{name}: {m}"
                        if found not in local_secrets:
                            local_secrets[found] = []
                        local_secrets[found].append(rel_path)
        except:
            pass
        return local_secrets

    files = []
    for root, _, filenames in os.walk(download_path):
        for f in filenames:
            files.append(os.path.join(root, f))

    with ThreadPoolExecutor(max_workers=JSLUICE_THREADS) as executor:
        results = list(executor.map(scan_file, files))

    for res in results:
        for secret, paths in res.items():
            if secret not in secrets_map:
                secrets_map[secret] = []
            secrets_map[secret].extend(paths)
            secrets_map[secret] = list(set(secrets_map[secret]))

    return list(secrets_map.keys()), secrets_map

# =========================================================
# 🧬 XNLINKFINDER (DEEP DISCOVERY)
# =========================================================
def run_xnlinkfinder(js_files, paths):
    print("[+] Running xnLinkFinder for deep discovery")
    
    if not js_files:
        return []
        
    js_list_file = f"{paths['js']}/js_list_for_xn.txt"
    out_file = f"{paths['js']}/xn_links.txt"
    
    save_txt(js_list_file, js_files)
    
    try:
        # -i input list, -o output links, -sp output parameters, -t timeout, -d depth
        cmd = f"/home/akram/.local/bin/xnLinkFinder -i {js_list_file} -o {out_file} -sp {paths['js']}/xn_params.txt -t {XNLINKFINDER_TIMEOUT} -d {XNLINKFINDER_DEPTH}"
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        links = []
        if os.path.exists(out_file):
            with open(out_file, 'r') as f:
                links = [line.strip() for line in f if line.strip()]
        
        return links
    except Exception as e:
        print(f"[-] Error in xnLinkFinder: {e}")
        return []


# =========================================================
# 🔎 ENDPOINT PROBE
# =========================================================
def probe_endpoints(endpoints, domain, paths):
    print(f"[+] Probing {len(endpoints)} discovered endpoints for validity...")
    
    if not endpoints:
        return []
        
    tmp_in = f"{paths['js']}/tmp_endpoints.txt"
    tmp_out = f"{paths['js']}/probed_endpoints.json"
    
    # Filter to keep only those that look like full URLs or paths for probing
    to_probe = []
    for ep in endpoints:
        if ep.startswith("http"):
            to_probe.append(ep)
        elif ep.startswith("/"):
            to_probe.append(f"https://{domain}{ep}")
            
    if not to_probe:
        return []
        
    save_txt(tmp_in, to_probe)
    
    try:
        # Fast probe with httpx
        cmd = f"/home/akram/go/bin/httpx -l {tmp_in} -status-code -silent -threads {HTTPX_THREADS} -json -o {tmp_out}"
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        probed = []
        if os.path.exists(tmp_out):
            with open(tmp_out, 'r') as f:
                for line in f:
                    data = json.loads(line)
                    probed.append({
                        "url": data.get("url"),
                        "status": data.get("status_code"),
                        "length": data.get("content_length")
                    })
        return probed
    except:
        return []
    finally:
        if os.path.exists(tmp_in): os.remove(tmp_in)


# =========================================================
# 🧠 MAIN JS ENUM
# =========================================================
def run_js_enum(domain, targets, paths, debug=False):
    print("\n[+] JavaScript Enumeration (INTELLIGENCE LAYER)\n")

    # 1. Passive URLs
    passive_urls = collect_urls(domain)

    # 2. Active crawl
    crawled_urls = crawl_targets(targets)

    # 3. Merge & Filter Scope
    all_urls = unique_list(passive_urls + crawled_urls)
    scoped_urls = filter_scope(all_urls, domain)

    # 4. Extract JS Files
    js_files = extract_js(scoped_urls)

    # 5. Download & Deep Extraction (with mapping)
    download_path = f"{paths['js']}/downloads"
    download_js_files(js_files, download_path)
    
    endpoints, endpoints_map = extract_endpoints(download_path)
    secrets, secrets_map = detect_secrets(download_path)

    # 6. Deep extraction (xnLinkFinder)
    xn_endpoints = run_xnlinkfinder(js_files, paths)
    endpoints = unique_list(endpoints + xn_endpoints)

    # 7. Probe discovered endpoints
    probed_results = probe_endpoints(endpoints, domain, paths)

    # 8. Intelligence Mapping
    intelligence = {
        "domain": domain,
        "files_count": len(js_files),
        "endpoints_count": len(endpoints),
        "secrets_count": len(secrets),
        "probed_alive": len(probed_results),
        "mappings": {
            "endpoints": endpoints_map,
            "secrets": secrets_map
        }
    }

    # SAVE OUTPUT
    save_txt(f"{paths['js']}/urls.txt", scoped_urls)
    save_txt(f"{paths['js']}/js_files.txt", js_files)
    save_txt(f"{paths['js']}/endpoints.txt", endpoints)
    save_txt(f"{paths['js']}/secrets.txt", secrets)
    save_json(f"{paths['js']}/intelligence_map.json", intelligence)
    save_json(f"{paths['js']}/probed_results.json", probed_results)

    print(f"[+] Total URLs: {len(scoped_urls)}")
    print(f"[+] JS files: {len(js_files)}")
    print(f"[+] Endpoints discovered: {len(endpoints)}")
    print(f"[+] Secrets found: {len(secrets)}")
    print(f"[+] Probed endpoints (Alive): {len(probed_results)}")

    return js_files, endpoints, secrets