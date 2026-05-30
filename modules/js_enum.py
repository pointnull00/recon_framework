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
    JSLUICE_THREADS,
    HTTPX_THREADS,
    XNLINKFINDER_TIMEOUT,
    XNLINKFINDER_DEPTH,
    DEEP_JS_SCAN,
    EXCLUDED_EXTENSIONS,
    HIGH_VALUE_EXTENSIONS
)
from config.tools import (
    GETJS, SUBJS, KATANA, 
    JSLUICE, XNLINKFINDER, HTTPX, ANEW
)
from core.runner import run_command, run_command_shell
from urllib.parse import urlparse

# =========================================================
# 🗺️ URL MAPPING LOGIC
# =========================================================
def load_js_url_mapping(download_path):
    mapping = {}
    # httpx -srd creates a 'response' directory containing an index.txt
    index_file = os.path.join(download_path, "response", "index.txt")
    if os.path.exists(index_file):
        with open(index_file, "r") as f:
            for line in f:
                parts = line.strip().split(" ")
                if len(parts) >= 2:
                    local_path = parts[0]
                    remote_url = parts[1]
                    # Map the absolute path
                    abs_local_path = os.path.abspath(local_path)
                    mapping[abs_local_path] = remote_url
                    # Map the basename as a fallback for relative matches
                    basename = os.path.basename(local_path)
                    mapping[basename] = remote_url
    return mapping

def get_remote_url(source_path, mapping):
    """Safely retrieves the remote URL from mapping, avoiding local path fallbacks."""
    if not source_path or source_path == "unknown":
        return ""
    
    # Try absolute path first
    abs_path = os.path.abspath(source_path)
    if abs_path in mapping:
        return mapping[abs_path]
        
    # Try basename next
    base = os.path.basename(source_path)
    if base in mapping:
        return mapping[base]
        
    return ""

def get_base_url(url):
    try:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}"
    except:
        return ""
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
    "Stripe API Key": r"sk_live_[0-9a-zA-Z]{24}\b",
    "Stripe Restricted Key": r"rk_live_[0-9a-zA-Z]{24}\b",
    "Stripe Publishable Key": r"pk_live_[0-9a-zA-Z]{24}\b",
    "PayPal Braintree Access Token": r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",
    "Square Access Token": r"sq0atp-[0-9A-Za-z\-_]{22}",
    "Square OAuth Secret": r"sq0csp-[0-9A-Za-z\-_]{43}",
    "Razorpay API Key": r"rzp_(live|test)_[a-zA-Z0-9]{14}",
    "Razorpay API Secret": r"(?i)rzp_secret[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9]{24})[\"']",

    # --- Database & Storage ---
    "Database Connection String": r"(mongodb|postgres|mysql|redis|mssql):\/\/[^\s\"']+",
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
    "Datadog API Key": r"\b[a-f0-9]{32}\b",
    "Artifactory API Key": r"AKC[a-zA-Z0-9]{10,}",
    "Jenkins Token": r"11[a-f0-9]{30}",
    "Docker Registry Token": r"docker_token\s*[:=]\s*[a-zA-Z0-9\-]{20,}",
    "Jira API Token": r"ATATT[a-zA-Z0-9-_=]{100,}"
}


# =========================================================
# 🔧 RUN COMMAND
# =========================================================

# =========================================================
# 🌐 PASSIVE URL COLLECTION
# =========================================================
def collect_urls(domain, targets, paths, base_latency=5):
    """Collect JS-specific URLs via getJS. gau/waybackurls are handled by crawler.py."""
    print("[+] Collecting JS URLs (getJS)")

    med_timeout = get_tool_timeout(base_latency, "medium")

    # Use actual targets instead of just the root domain, if available
    input_targets = targets if targets else [f"https://{domain}"]
    fd, tmp_targets = tempfile.mkstemp()
    with os.fdopen(fd, 'w') as f:
        for t in input_targets:
            f.write(f"{t}\n")
            
    try:
        # getJS: discovers JS files linked from the target
        getjs_urls = run_command(
            [GETJS, "--input", tmp_targets, "--complete", "--timeout", str(med_timeout)],
            timeout=med_timeout * 2,
            cwd=paths['js']
        )
        getjs_urls = [u for u in getjs_urls if u.startswith("http")]
    finally:
        if os.path.exists(tmp_targets):
            os.remove(tmp_targets)

    # Save standalone getJS output
    save_txt(f"{paths['js']}/getjs_raw.txt", getjs_urls)
    print(f"  [getJS] {len(getjs_urls)} URLs")

    return unique_list(getjs_urls)


# =========================================================
# 🕷️ ACTIVE CRAWLING
# =========================================================
def crawl_targets(targets, paths, base_latency=5):
    """Active crawl with katana for JS discovery. gospider is handled by crawler.py."""
    if not targets:
        return []

    print(f"[+] Crawling {len(targets)} targets (katana — JS-focused)...")

    heavy_timeout = get_tool_timeout(base_latency, "heavy")

    def crawl_single(t):
        return run_command(
            [KATANA, "-u", t, "-jc", "-kf", "all", "-c", str(KATANA_THREADS), "-d", str(KATANA_DEPTH), "-silent", "-timeout", str(heavy_timeout)],
            timeout=heavy_timeout * 2,
            cwd=paths['endpoints']
        )

    with ThreadPoolExecutor(max_workers=min(len(targets), 5)) as executor:
        results = list(executor.map(crawl_single, targets))

    urls = []
    for r in results:
        urls.extend(r)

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
        cmd = [HTTPX, "-l", tmp_urls, "-sr", "-srd", download_path, "-silent", "-threads", str(HTTPX_THREADS), "-timeout", str(med_timeout)]
        run_command(cmd, cwd=os.path.dirname(download_path))

        # Discover subdomains from discovered JS URLs using subjs
        print("[+] Extracting subdomains from JS URLs (subjs)")
        subjs_cmd = f"{SUBJS} -i {tmp_urls} | {ANEW}"
        subdomains = run_command_shell(subjs_cmd, cwd=os.path.dirname(download_path))
        subdomains = [s for s in (subdomains or []) if s.strip()]

        # Save standalone subjs output
        subjs_out = os.path.join(os.path.dirname(download_path), "subjs_raw.txt")
        save_txt(subjs_out, subdomains)
        print(f"  [subjs] {len(subdomains)} subdomains discovered")

        return subdomains
    finally:
        if os.path.exists(tmp_urls):
            os.remove(tmp_urls)


# =========================================================
# 🔗 ENDPOINT EXTRACTION (SMART)
# =========================================================
def extract_endpoints(download_path):
    print("[+] Extracting endpoints from downloaded JS (jsluice - BATCHED)")
    
    if not os.path.exists(download_path) or not os.listdir(download_path):
        return [], {}

    endpoints_map = {} 
    
    mapping = load_js_url_mapping(download_path)
    
    try:
        files = []
        for root, _, filenames in os.walk(download_path):
            for f in filenames:
                files.append(os.path.join(root, f))
                
        if not files:
            return [], {}
            
        files_input = "\n".join(files)
        cmd = [JSLUICE, "urls"]
        from core.runner import run_command_with_input
        res_lines = run_command_with_input(cmd, input_data=files_input, cwd=os.path.dirname(download_path))
        
        for line in res_lines:
            if not line.strip(): continue
            try:
                data = json.loads(line)
                url = data.get("url")
                source_path = data.get("filename", data.get("source", "unknown"))
                
                if url:
                    origin_url = get_remote_url(source_path, mapping)
                    if origin_url:
                        # If url is relative, make it absolute using the origin host
                        if not url.startswith("http"):
                            base_host = get_base_url(origin_url)
                            if url.startswith("/"):
                                url = base_host + url
                            else:
                                url = base_host + "/" + url
                    
                    if url not in endpoints_map:
                        endpoints_map[url] = []
                    
                    # Store the clean origin URL as the source instead of the local path
                    display_source = origin_url if origin_url else "unknown_source"
                    if display_source not in endpoints_map[url]:
                        endpoints_map[url].append(display_source)
            except:
                continue

    except Exception as e:
        print(f"[-] Error in extract_endpoints: {e}")

    return list(endpoints_map.keys()), endpoints_map


# =========================================================
# 🔑 SECRET DETECTION (LIGHT)
# =========================================================
def detect_secrets(download_path):
    print("[+] Detecting secrets in downloaded JS (jsluice - BATCHED + Deep Regex)")
    
    if not os.path.exists(download_path) or not os.listdir(download_path):
        return [], {}

    secrets_map = {}
    mapping = load_js_url_mapping(download_path)
    
    # 1. BATCHED jsluice scan
    try:
        files = []
        for root, _, filenames in os.walk(download_path):
            for f in filenames:
                files.append(os.path.join(root, f))
                
        if files:
            files_input = "\n".join(files)
            cmd = [JSLUICE, "secrets"]
            from core.runner import run_command_with_input
            res_lines = run_command_with_input(cmd, input_data=files_input, cwd=os.path.dirname(download_path))
            for line in res_lines:
                if not line.strip(): continue
                try:
                    data = json.loads(line)
                    secret = f"{data.get('kind')}: {data.get('data')}"
                    source_path = data.get("filename", data.get("source", "unknown"))
                    
                    if secret not in secrets_map:
                        secrets_map[secret] = []
                    
                    origin_url = get_remote_url(source_path, mapping)
                    display_source = origin_url if origin_url else "unknown_source"
                    if display_source not in secrets_map[secret]:
                        secrets_map[secret].append(display_source)
                except:
                    continue
    except Exception as e:
        print(f"[-] Error in detect_secrets jsluice: {e}")

    # 2. Deep Regex (controlled by DEEP_JS_SCAN setting)
    if not DEEP_JS_SCAN:
        print("  [!] DEEP_JS_SCAN disabled — skipping regex scan")
        return list(secrets_map.keys()), secrets_map

    def scan_file_regex(f_path):
        local_secrets = {}
        
        # Skip overly large files to prevent OOM / ReDoS (jsluice already covers them)
        try:
            if os.path.getsize(f_path) > 3 * 1024 * 1024:  # 3 MB limit for regex
                return local_secrets
        except:
            pass

        try:
            with open(f_path, 'r', errors='ignore') as f:
                content = f.read()
                
            # Chunk the content to avoid catastrophic backtracking on single-line minified files
            chunk_size = 100 * 1024
            overlap = 1024
            
            chunks = []
            if len(content) > chunk_size:
                for i in range(0, len(content), chunk_size - overlap):
                    chunks.append(content[i:i+chunk_size])
            else:
                chunks = [content]

            for chunk in chunks:
                for name, pattern in REGEX_PATTERNS.items():
                    matches = re.findall(pattern, chunk)
                    for m in matches:
                        if isinstance(m, tuple): m = m[1]
                        found = f"{name}: {m}"
                        if found not in local_secrets:
                            local_secrets[found] = []
                        origin_url = get_remote_url(f_path, mapping)
                        display_source = origin_url if origin_url else "unknown_source"
                        local_secrets[found].append(display_source)
        except:
            pass
        return local_secrets

    files = []
    for root, _, filenames in os.walk(download_path):
        for f in filenames:
            files.append(os.path.join(root, f))

    with ThreadPoolExecutor(max_workers=JSLUICE_THREADS) as executor:
        regex_results = list(executor.map(scan_file_regex, files))

    for res in regex_results:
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
    mapping = load_js_url_mapping(download_path)
    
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
                
                # Extract API routes and resolve to absolute URLs using the origin host
                origin_url = get_remote_url(f_path, mapping)
                base_host = get_base_url(origin_url) if origin_url else f"https://{domain}"
                
                for api in api_pattern.findall(content):
                    api = api.strip()
                    if api:
                        local_api.append(f"{base_host}{api}")
                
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
def run_xnlinkfinder(domain, js_files, paths, base_latency=5):
    print("[+] Running xnLinkFinder for deep discovery")
    
    if not js_files:
        return []

    js_list_file = f"{paths['js']}/js_list_tmp.txt"
    out_file = f"{paths['js']}/xn_links.txt"
    
    with open(js_list_file, "w") as f:
        for js in js_files:
            f.write(f"{js}\n")
            
    try:
        # -i input list, -o output links, -op output parameters, -t timeout, -d depth
        # NEW: Added -sf {domain} as it is now mandatory in recent versions
        deep_timeout = get_tool_timeout(base_latency, "deep")
        cmd = [XNLINKFINDER, "-i", js_list_file, "-o", out_file, "-op", f"{paths['js']}/xn_params.txt", "-sf", domain, "-t", str(deep_timeout), "-d", str(XNLINKFINDER_DEPTH)]
        run_command(cmd, timeout=deep_timeout * 2, cwd=paths['js'], debug_path=f"{paths['base']}/debug.txt")
        
        links = []
        if os.path.exists(out_file):
            with open(out_file, 'r') as f:
                for line in f:
                    ep = line.strip()
                    if ep:
                        # Reconstruct poisoned URLs containing local paths instead of discarding
                        ep_lower = ep.lower()
                        if "xn_params.txt" in ep_lower or ":////home/" in ep_lower or ":///home/" in ep_lower:
                            if "xn_params.txt" in ep_lower:
                                idx = ep_lower.find("xn_params.txt")
                                rel_path = ep[idx + len("xn_params.txt"):]
                                if not rel_path.startswith("/"):
                                    rel_path = "/" + rel_path
                                rel_path = rel_path.replace("/./", "/")
                                ep = f"https://{domain}{rel_path}"
                            elif ep_lower.startswith("http:///home/") or ep_lower.startswith(":////home/"):
                                if domain in ep_lower:
                                    idx = ep_lower.find(domain)
                                    rel_path = ep[idx + len(domain):]
                                    if not rel_path.startswith("/"):
                                        rel_path = "/" + rel_path
                                    rel_path = rel_path.replace("/./", "/")
                                    ep = f"https://{domain}{rel_path}"
                            
                        # Make contextual using xnLinkFinder's output if possible,
                        # but xnLinkFinder may just output relative links.
                        if not ep.startswith("http"):
                            if ep.startswith("/"):
                                ep = f"https://{domain}{ep}"
                            else:
                                ep = f"https://{domain}/{ep}"
                        links.append(ep)
        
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
    
    # Filter to keep only those that look like full URLs for probing
    to_probe = []
    for ep in endpoints:
        if ep.startswith("http"):
            to_probe.append(ep)
        elif ep.startswith("/"):
            # Fallback if any relative paths leaked
            to_probe.append(f"https://{domain}{ep}")
            
    if not to_probe:
        return []
        
    save_txt(tmp_in, to_probe)
    
    try:
        # Fast probe with httpx
        cmd = [HTTPX, "-l", tmp_in, "-status-code", "-silent", "-threads", str(HTTPX_THREADS), "-json", "-o", tmp_out, "-timeout", str(med_timeout)]
        run_command(cmd, cwd=paths['js'])
        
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
def run_js_enum(domain, targets, paths, debug=False, base_latency=5, extra_js=None):
    print("\n[+] JavaScript Enumeration (INTELLIGENCE LAYER)\n")

    # 1. Passive URLs (getJS only — gau/waybackurls handled by crawler.py)
    passive_urls = collect_urls(domain, targets, paths, base_latency=base_latency)

    # 2. Active crawl
    crawled_urls = crawl_targets(targets, paths, base_latency=base_latency)

    # 3. Merge & Filter Scope
    all_urls = unique_list(passive_urls + crawled_urls)
    scoped_urls = filter_scope(all_urls, domain)

    # 4. Extract JS Files + merge any pre-collected JS from crawlers
    js_files = extract_js(scoped_urls)
    if extra_js:
        js_files = unique_list(js_files + extra_js)

    # 5. Download & Deep Extraction (with mapping)
    download_path = f"{paths['js']}/downloads"
    js_subdomains_from_urls = download_js_files(js_files, download_path, base_latency=base_latency)
    
    endpoints, endpoints_map = extract_endpoints(download_path)
    secrets, secrets_map = detect_secrets(download_path)
    
    # NEW: Deep Intel Extraction
    ext_domains, int_subdomains, api_routes = extract_js_intel(download_path, domain)
    all_subdomains = unique_list((js_subdomains_from_urls if js_subdomains_from_urls else []) + int_subdomains)

    # 6. Deep extraction (xnLinkFinder)
    xn_endpoints = run_xnlinkfinder(domain, js_files, paths, base_latency=base_latency)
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

    # ---------------------------------
    # 🎯 SCORE JS FILES
    # ---------------------------------
    js_scores = []
    # urlparse already imported at module level
    for js_url in js_files:
        try:
            parsed = urlparse(js_url)
            # httpx saves to <domain>/<path>
            match_str = f"{parsed.netloc}{parsed.path}".strip("/")
        except:
            match_str = js_url

        file_endpoints = 0
        file_secrets = 0

        # Count endpoints found in this file
        for ep, sources in endpoints_map.items():
            if any(match_str in src or src in match_str for src in sources):
                file_endpoints += 1

        # Count secrets found in this file
        for sec, sources in secrets_map.items():
            if any(match_str in src or src in match_str for src in sources):
                file_secrets += 1

        # Calculate score (0 if no intel)
        score = score_js(js_url, file_endpoints, file_secrets)
        if score > 0:
            js_scores.append({
                "url": js_url,
                "score": score,
                "endpoints": file_endpoints,
                "secrets": file_secrets
            })

    # Sort descending
    js_scores = sorted(js_scores, key=lambda x: x["score"], reverse=True)
    save_json(f"{paths['js']}/js_scores.json", js_scores)

    # Save readable scores
    with open(f"{paths['js']}/js_scores.txt", "w") as f:
        f.write(f"--- JS FILES RANKED BY INTELLIGENCE SCORE ---\n\n")
        for item in js_scores:
            f.write(f"[Score: {item['score']:>3}] {item['url']} (Endpoints: {item['endpoints']}, Secrets: {item['secrets']})\n")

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