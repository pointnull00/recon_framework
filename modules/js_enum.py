import subprocess
import re
import json
import tempfile
import os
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
        return []

    endpoints = set()
    
    try:
        # Use find to avoid "Argument list too long" and pipe to jsluice
        cmd = f"find {download_path} -type f | /home/akram/go/bin/jsluice urls -c {JSLUICE_THREADS}"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        for line in result.stdout.splitlines():
            if not line.strip(): continue
            try:
                data = json.loads(line)
                if "url" in data:
                    endpoints.add(data["url"])
            except:
                pass
    except Exception as e:
        print(f"[-] Error in extract_endpoints: {e}")

    return list(endpoints)


# =========================================================
# 🔑 SECRET DETECTION (LIGHT)
# =========================================================
def detect_secrets(download_path):
    print("[+] Detecting secrets in downloaded JS (jsluice)")
    
    if not os.path.exists(download_path) or not os.listdir(download_path):
        return []

    secrets = set()
    
    try:
        # Use find to avoid "Argument list too long" and pipe to jsluice
        cmd = f"find {download_path} -type f | /home/akram/go/bin/jsluice secrets -c {JSLUICE_THREADS}"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        for line in result.stdout.splitlines():
            if not line.strip(): continue
            try:
                data = json.loads(line)
                if "kind" in data and "data" in data:
                    secrets.add(f"{data['kind']}: {data['data']}")
            except:
                pass
    except Exception as e:
        print(f"[-] Error in detect_secrets: {e}")

    return list(secrets)

# =========================================================
# 🧬 XNLINKFINDER (DEEP DISCOVERY)
# =========================================================
def run_xnlinkfinder(js_files, paths):
    print("[+] Running xnLinkFinder for deep discovery")
    
    if not js_files:
        return [], []
        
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
# 🧠 MAIN JS ENUM
# =========================================================
def run_js_enum(domain, targets, paths, debug=False):
    print("\n[+] JavaScript Enumeration (PRO CLEAN)\n")

    # 1. Passive URLs
    passive_urls = collect_urls(domain)

    # 2. Active crawl
    crawled_urls = crawl_targets(targets)

    # 3. Merge
    all_urls = unique_list(passive_urls + crawled_urls)

    # 4. Scope filter
    scoped_urls = filter_scope(all_urls, domain)

    # 5. Extract JS
    js_files = extract_js(scoped_urls)

    # 6. Extract endpoints (jsluice on downloaded files)
    download_path = f"{paths['js']}/downloads"
    download_js_files(js_files, download_path)
    
    endpoints = extract_endpoints(download_path)

    # 7. Deep extraction (xnLinkFinder)
    xn_endpoints = run_xnlinkfinder(js_files, paths)
    endpoints = unique_list(endpoints + xn_endpoints)

    # 8. Detect secrets (jsluice on downloaded files)
    secrets = detect_secrets(download_path)

    # 8. Score JS individually
    scored_js = []

    for js in js_files:
        score = score_js(js, endpoints_count=0, secrets=0)

        # bonus if endpoint keywords inside js url
        if any(k in js.lower() for k in ["api", "auth", "admin"]):
            score += 3

        scored_js.append({
            "js": js,
            "score": score
        })

    scored_js = sorted(scored_js, key=lambda x: x["score"], reverse=True)

    # SAVE OUTPUT
    save_txt(f"{paths['js']}/urls.txt", scoped_urls)
    save_txt(f"{paths['js']}/js_files.txt", js_files)
    save_txt(f"{paths['js']}/endpoints.txt", endpoints)
    save_txt(f"{paths['js']}/secrets.txt", secrets)
    save_json(f"{paths['js']}/js_scored.json", scored_js)

    print(f"[+] Total URLs: {len(scoped_urls)}")
    print(f"[+] JS files: {len(js_files)}")
    print(f"[+] Endpoints: {len(endpoints)}")
    print(f"[+] Secrets: {len(secrets)}")

    return js_files, endpoints, secrets