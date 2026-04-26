import subprocess
import re
import json
import tempfile
import os
from concurrent.futures import ThreadPoolExecutor
from core.output import save_txt, save_json, unique_list, filter_scope, debug_log, clean_data
from core.utils import get_tool_timeout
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
    XNLINKFINDER_DEPTH,
    GETJS_THREADS,
    SUBJS_THREADS,
    DEEP_JS_SCAN,
    EXCLUDED_EXTENSIONS,
    HIGH_VALUE_EXTENSIONS
)

# =========================================================
# 🛡️ DEEP REGEX PATTERNS (SECRETS)
# =========================================================
REGEX_PATTERNS = {
    # --- Cloud & Infrastructure ---
    "AWS Access Key ID": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Access Key": r"(?i)aws_secret_access_key[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9+/]{40})[\"']",
    "AWS Session Token": r"(?i)aws_session_token[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9+/]{128,})[\"']",
    "AWS Account ID": r"\b\d{12}\b",
    "Google API Key": r"AIza[0-9A-Za-z-_]{35}",
    "Google Cloud Platform API Key": r"AIza[0-9A-Za-z-_]{35}",
    "Google Cloud Platform OAuth": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    "Firebase URL": r"https://[a-z0-9.-]+\.firebaseio\.com",
    "Azure Client Secret": r"[0-9a-zA-Z]{3,4}~[0-9a-zA-Z]{3,4}~[0-9a-zA-Z]{30,40}",
    "DigitalOcean Access Token": r"dop_v1_[a-f0-9]{64}",
    "Heroku API Key": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    "Cloudinary Basic Auth": r"cloudinary://[0-9]{15}:[a-zA-Z0-9_-]+@[a-zA-Z0-9_-]+",
    "Algolia API Key": r"algoliasearch\.initIndex\(['\"][a-zA-Z0-9_-]+['\"], ['\"][a-f0-9]{32}['\"]",

    # --- Social & Communication ---
    "Slack Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z]{10,48}",
    "GitHub Personal Access Token": r"ghp_[a-zA-Z0-9]{36}",
    "GitHub OAuth": r"gho_[a-zA-Z0-9]{36}",
    "GitLab Personal Access Token": r"glpat-[0-9a-zA-Z\-]{20}",
    "Discord Bot Token": r"OT[0-9a-zA-Z\._\-]{57}",
    "Discord Webhook": r"https://discordapp\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+",
    "Telegram Bot Token": r"[0-9]{9,10}:[a-zA-Z0-9_-]{35}",
    "Facebook Access Token": r"EAACEdEose0cBA[0-9A-Za-z]+",
    "Facebook OAuth": r"[fF][aA][cC][eE][bB][oO][oO][kK].{0,30}['\" \t]([0-9a-f]{32})['\" \t]",
    "Twitter OAuth": r"[tT][wW][iI][tT][tT][eE][rR].{0,30}['\" \t]([0-9a-zA-Z]{35,44})['\" \t]",
    "Twilio API Key": r"SK[0-9a-fA-F]{32}",
    "Twilio Auth Token": r"(?i)twilio_auth_token[\"']?\s*[:=]\s*[\"']([a-f0-9]{32})[\"']",
    "Mailgun API Key": r"key-[0-9a-f]{32}",
    "MailChimp API Key": r"[0-9a-f]{32}-us[0-9]{1,2}",
    "SendGrid API Key": r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}",
    "SendGrid API Key (Old)": r"SG\.[a-zA-Z0-9_-]{22,64}",

    # --- Payments & E-commerce ---
    "Stripe API Key": r"sk_live_[0-9a-zA-Z]{24}",
    "Stripe Restricted Key": r"rk_live_[0-9a-zA-Z]{24}",
    "Stripe Publishable Key": r"pk_live_[0-9a-zA-Z]{24}",
    "PayPal Braintree Access Token": r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",
    "Square Access Token": r"sq0atp-[0-9A-Za-z\-_]{22}",
    "Square OAuth Secret": r"sq0csp-[0-9A-Za-z\-_]{43}",
    "Razorpay API Key": r"rzp_(live|test)_[a-zA-Z0-9]{14}",
    "Razorpay API Secret": r"(?i)rzp_secret[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9]{24})[\"']",

    # --- Database & Storage ---
    "Database Connection String": r"(mongodb|postgres|mysql|redis|mssql):\/\/.*",
    "MongoDB Connection String": r"mongodb(\+srv)?:\/\/[a-zA-Z0-9._%+-]+:[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\/?[a-zA-Z0-9._%+-]*",
    "Redis Connection String": r"redis:\/\/[a-zA-Z0-9._%+-]+:[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}:[0-9]{1,5}",
    "Amazon S3 Bucket": r"https?:\/\/([a-z0-9\.-]+)\.s3\.amazonaws\.com",
    "DigitalOcean Spaces": r"https?:\/\/([a-z0-9\.-]+)\.[a-z0-9-]+\.digitaloceanspaces\.com",
    "Google Storage Bucket": r"gs:\/\/[a-z0-9\.-]+",

    # --- Generic & High Value ---
    "Generic Secret": r"(?i)(key|secret|token|password|auth|api_key|access_key|private_key|auth_token)[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9-_]{16,})[\"']",
    "Bearer Token": r"Bearer\s+[a-zA-Z0-9\-\._\~\+\/]+",
    "JSON Web Token (JWT)": r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
    "IP Address": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
    "Internal IP": r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}",
    "Common Sensitive Path": r"/(admin|config|setup|backup|debug|dev|internal|vpn|auth|v1|v2|v3|graphql|api|rest|wp-admin|wp-content|etc|passwd|shadow|ssh)\b",
    "URL with Credentials": r"[a-zA-Z0-9]+:\/\/[a-zA-Z0-9_]+:[a-zA-Z0-9_]+@[a-zA-Z0-9.-]+",
    "Private Key (RSA)": r"-----BEGIN RSA PRIVATE KEY-----",
    "Private Key (Generic)": r"-----BEGIN [A-Z ]+ PRIVATE KEY-----",
    
    # --- Specialized Tools ---
    "New Relic License Key": r"NRAL-[a-f0-9]{20,40}",
    "Datadog API Key": r"[a-f0-9]{32}",
    "Artifactory API Key": r"AKC[a-zA-Z0-9]{10,}",
    "Jenkins Token": r"11[a-f0-9]{30}",
    "Docker Registry Token": r"docker_token\s*[:=]\s*[a-zA-Z0-9\-]{20,}",
    "Jira API Token": r"ATATT[a-zA-Z0-9-_=]{100,}"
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
def collect_urls(domain, base_latency=5):
    print("[+] Collecting URLs (gau, waybackurls, getJS)")
    
    # Tool-specific timeouts
    fast_timeout = get_tool_timeout(base_latency, "fast")
    med_timeout = get_tool_timeout(base_latency, "medium")

    urls = []
    # gau
    urls += run_cmd(f"/home/akram/go/bin/gau {domain} --threads {GAU_THREADS} --timeout {fast_timeout}")
    # waybackurls
    urls += run_cmd(f"/home/akram/go/bin/waybackurls {domain}")
    # getJS
    urls += run_cmd(f"/home/akram/go/bin/getJS --url {domain} --complete --threads {GETJS_THREADS} --timeout {med_timeout}")

    return unique_list(urls)


# =========================================================
# 🕷️ ACTIVE CRAWLING
# =========================================================
def crawl_targets(targets, base_latency=5):
    print("[+] Crawling targets (katana, gospider)")
    
    heavy_timeout = get_tool_timeout(base_latency, "heavy")

    urls = []

    for t in targets:
        # Optimized katana for JS discovery
        urls += run_cmd(f"/home/akram/go/bin/katana -u {t} -jc -kf all -c {KATANA_THREADS} -d {KATANA_DEPTH} -silent -timeout {heavy_timeout}")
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
        u_lower = u.lower()
        # Global Exclusion Filter (Strict)
        if any(bad in u_lower for bad in EXCLUDED_EXTENSIONS):
            continue
            
        # Binary/Archive Filter (Discovery only, skip download)
        if any(hve in u_lower for hve in HIGH_VALUE_EXTENSIONS):
            continue

        if ".js" in u_lower:
            js_files.append(u.split("?")[0])

    return unique_list(js_files)


# =========================================================
# 📥 DOWNLOAD JS FILES (FOR ANALYSIS)
# =========================================================
def download_js_files(js_urls, download_path, base_latency=5):
    print(f"[+] Downloading {len(js_urls)} JS files for analysis...")
    
    if not js_urls:
        return []
        
    os.makedirs(download_path, exist_ok=True)
    
    med_timeout = get_tool_timeout(base_latency, "medium")
    
    # Save URLs to a temp file for httpx
    fd, tmp_urls = tempfile.mkstemp()
    with os.fdopen(fd, 'w') as f:
        for url in js_urls:
            f.write(f"{url}\n")
            
    try:
        # httpx -sr (save response) -srd (save response directory)
        cmd = f"/home/akram/go/bin/httpx -l {tmp_urls} -sr -srd {download_path} -silent -threads {HTTPX_THREADS} -timeout {med_timeout}"
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # NEW: Discover subdomains from discovered JS URLs using subjs
        print("[+] Extracting subdomains from JS URLs (subjs)")
        subjs_cmd = f"/home/akram/go/bin/subjs -i {tmp_urls} | /home/akram/go/bin/anew"
        subdomains = run_cmd(subjs_cmd)
        return subdomains if subdomains else []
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
# 🏗️ DOMAIN & SUBDOMAIN EXTRACTION (DEEP)
# =========================================================
def extract_js_intel(download_path, domain):
    print("[+] Deep Intelligence Extraction (Domains & API Routes)")
    
    if not os.path.exists(download_path) or not os.listdir(download_path):
        return [], [], []

    domains = []
    subdomains = []
    api_routes = []
    
    # Patterns for extraction
    domain_pattern = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]')
    api_pattern = re.compile(r'/(?:api|v[0-9]|graphql|rest|v1|v2|v3|wp-json|api-v1|api-v2)/[a-zA-Z0-9\-\._~%+/]*')

    def analyze_content(f_path):
        local_domains = []
        local_subdomains = []
        local_api = []
        try:
            with open(f_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
                # Extract domains
                found_domains = domain_pattern.findall(content)
                for d in found_domains:
                    d = d.strip().lower()
                    if len(d) < 4: continue
                    if domain in d:
                        local_subdomains.append(d)
                    else:
                        local_domains.append(d)
                
                # Extract API routes
                local_api = [api.strip() for api in api_pattern.findall(content)]
                
        except:
            pass
        return list(set(local_domains)), list(set(local_subdomains)), list(set(local_api))

    files = []
    for root, _, filenames in os.walk(download_path):
        for f in filenames:
            files.append(os.path.join(root, f))

    with ThreadPoolExecutor(max_workers=JSLUICE_THREADS) as executor:
        results = list(executor.map(analyze_content, files))

    for d_list, sd_list, api_list in results:
        domains.extend(d_list)
        subdomains.extend(sd_list)
        api_routes.extend(api_list)

    return unique_list(domains), unique_list(subdomains), unique_list(api_routes)

# =========================================================
# 🧬 XNLINKFINDER (DEEP DISCOVERY)
# =========================================================
def run_xnlinkfinder(js_files, paths, base_latency=5):
    print("[+] Running xnLinkFinder for deep discovery")
    
    if not js_files:
        return []
        
    deep_timeout = get_tool_timeout(base_latency, "deep")
    
    js_list_file = f"{paths['js']}/js_list_for_xn.txt"
    out_file = f"{paths['js']}/xn_links.txt"
    
    save_txt(js_list_file, js_files)
    
    try:
        # -i input list, -o output links, -sp output parameters, -t timeout, -d depth
        cmd = f"/home/akram/.local/bin/xnLinkFinder -i {js_list_file} -o {out_file} -sp {paths['js']}/xn_params.txt -t {deep_timeout} -d {XNLINKFINDER_DEPTH}"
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
def probe_endpoints(endpoints, domain, paths, base_latency=5):
    print(f"[+] Probing {len(endpoints)} discovered endpoints for validity...")
    
    if not endpoints:
        return []
        
    med_timeout = get_tool_timeout(base_latency, "medium")
    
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
        cmd = f"/home/akram/go/bin/httpx -l {tmp_in} -status-code -silent -threads {HTTPX_THREADS} -json -o {tmp_out} -timeout {med_timeout}"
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
def run_js_enum(domain, targets, paths, debug=False, base_latency=5):
    print("\n[+] JavaScript Enumeration (INTELLIGENCE LAYER)\n")

    # 1. Passive URLs
    passive_urls = collect_urls(domain, base_latency=base_latency)

    # 2. Active crawl
    crawled_urls = crawl_targets(targets, base_latency=base_latency)

    # 3. Merge & Filter Scope
    all_urls = unique_list(passive_urls + crawled_urls)
    scoped_urls = filter_scope(all_urls, domain)

    # 4. Extract JS Files
    js_files = extract_js(scoped_urls)

    # 5. Download & Deep Extraction (with mapping)
    download_path = f"{paths['js']}/downloads"
    js_subdomains_from_urls = download_js_files(js_files, download_path, base_latency=base_latency)
    
    endpoints, endpoints_map = extract_endpoints(download_path)
    secrets, secrets_map = detect_secrets(download_path)
    
    # NEW: Deep Intel Extraction
    ext_domains, int_subdomains, api_routes = extract_js_intel(download_path, domain)
    all_subdomains = unique_list((js_subdomains_from_urls if js_subdomains_from_urls else []) + int_subdomains)

    # 6. Deep extraction (xnLinkFinder)
    xn_endpoints = run_xnlinkfinder(js_files, paths, base_latency=base_latency)
    endpoints = unique_list(endpoints + xn_endpoints + api_routes)

    # 7. Probe discovered endpoints
    probed_results = probe_endpoints(endpoints, domain, paths, base_latency=base_latency)

    # 8. Intelligence Mapping
    intelligence = {
        "domain": domain,
        "files_count": len(js_files),
        "endpoints_count": len(endpoints),
        "secrets_count": len(secrets),
        "subdomains_count": len(all_subdomains),
        "external_domains_count": len(ext_domains),
        "probed_alive": len(probed_results),
        "mappings": {
            "endpoints": endpoints_map,
            "secrets": secrets_map,
            "subdomains": all_subdomains,
            "external_domains": ext_domains
        }
    }

    # SAVE RAW OUTPUT (Originals)
    save_txt(f"{paths['js']}/urls.txt", scoped_urls)
    save_txt(f"{paths['js']}/js_files.txt", js_files)
    save_txt(f"{paths['js']}/endpoints.txt", endpoints)
    save_txt(f"{paths['js']}/secrets.txt", secrets)
    save_txt(f"{paths['js']}/subdomains_from_js.txt", all_subdomains)
    save_txt(f"{paths['js']}/external_domains.txt", ext_domains)
    save_txt(f"{paths['js']}/api_routes.txt", api_routes)
    
    # SAVE CLEANED & ORGANIZED OUTPUT (Beside originals)
    save_txt(f"{paths['js']}/urls_internal.txt", clean_data(filter_scope(scoped_urls, domain)))
    save_txt(f"{paths['js']}/urls_external.txt", clean_data([u for u in scoped_urls if domain not in u]))
    save_txt(f"{paths['js']}/js_files_clean.txt", clean_data(js_files))
    save_txt(f"{paths['js']}/endpoints_clean.txt", clean_data(endpoints))
    save_txt(f"{paths['js']}/secrets_clean.txt", clean_data(secrets))
    
    save_json(f"{paths['js']}/intelligence_map.json", intelligence)
    save_json(f"{paths['js']}/probed_results.json", probed_results)

    # 📝 SAVE DETAILED READABLE VERSIONS
    with open(f"{paths['js']}/secrets_detailed.txt", "w") as f:
        f.write(f"--- SECRETS DISCOVERED IN {domain} ---\n\n")
        for secret, sources in secrets_map.items():
            f.write(f"SECRET: {secret}\n")
            f.write(f"SOURCE: {', '.join(sources)}\n")
            f.write("-" * 30 + "\n")

    with open(f"{paths['js']}/endpoints_detailed.txt", "w") as f:
        f.write(f"--- ENDPOINTS DISCOVERED IN {domain} ---\n\n")
        for ep, sources in endpoints_map.items():
            f.write(f"ENDPOINT: {ep}\n")
            f.write(f"SOURCE:   {', '.join(sources)}\n")
            f.write("-" * 30 + "\n")

    # =========================================================
    # 📊 READABLE SUMMARY
    # =========================================================
    print("-" * 50)
    print(f"💎 JS INTELLIGENCE SUMMARY: {domain}")
    print("-" * 50)
    print("-" * 50)
    print(f"📂 JS Files Found:      {len(js_files)}")
    print(f"🔗 Unique Endpoints:    {len(endpoints)}")
    print(f"🔑 Secrets Discovered:   {len(secrets)}")
    print(f"🌐 JS Subdomains:       {len(all_subdomains)}")
    print(f"📦 External Domains:    {len(ext_domains)}")
    print(f"✅ Probed (Alive):      {len(probed_results)}")
    print("-" * 50)

    if secrets:
        print("\n🔥 TOP SECRETS FOUND:")
        for s in secrets[:10]: # Show top 10
            # Try to find which file it came from
            source = secrets_map.get(s, ["unknown"])[0]
            print(f"   → {s}  [{source}]")
        if len(secrets) > 10:
            print(f"   ... and {len(secrets) - 10} more (see secrets.txt)")

    print("-" * 50 + "\n")

    return js_files, endpoints, secrets, all_subdomains