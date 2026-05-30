import re
from core.output import save_txt, save_json, unique_list
from core.scoring import keyword_score
from config.settings import EXCLUDED_EXTENSIONS


# =========================================================
# ❌ BAD JS PATTERNS (GARBAGE)
# =========================================================
BAD_JS_PATTERNS = [
    "google-analytics.com",
    "googletagmanager.com",
    "jquery.min.js",
    "jquery-ui.min.js",
    "bootstrap.min.js",
    "bootstrap.bundle.min.js",
    "fontawesome.js",
    "wp-embed.min.js",
    "wp-polyfill.min.js",
    "cloudflare.min.js",
    "recaptcha/api.js",
]


# =========================================================


from config.keywords import KEYWORDS

# =========================================================
# 🛡️ RISK CATEGORIES
# =========================================================
RISK_KEYWORDS = {
    "HIGH": [
        ".env", "config", "setup", "admin", "debug", "sql", "password", "secret", "private", 
        "internal", "vpn", "root", "dev", "staging", "test", "local", "backup", "dump", 
        "schema", "database", "key", "token", "credential", "login", "auth", "session", 
        "cookie", "jwt", "apikey", "access_key", "secret_key", "id_rsa", "ssh", "passwd", "shadow",
        ".bak", ".db", ".log", ".yaml", ".yml", ".tar.gz", ".zip", ".tgz", ".pem", ".p12", ".pfx", 
        ".sqlite", ".sqlite3", ".sh", ".bash_history", ".conf"
    ],
    "MEDIUM": [
        "api", "v1", "v2", "v3", "v4", "graphql", "rest", "wp-json", "user", "upload", 
        "download", "manage", "account", "profile", "billing", "payment", "subscribe", 
        "webhook", "callback", "client", "service", "app", "mobile", "ios", "android",
        "search", "filter", "query", "order", "cart", "checkout", "shipping"
    ],
    "LOW": [
        "static", "assets", "img", "css", "js", "fonts", "image", "vendor", "lib", 
        "node_modules", "jquery", "bootstrap", "react", "vue", "angular", "ext", 
        "public", "common", "main", "bundle", "style", "theme"
    ]
}


# =========================================================
# 🧹 FILTER JS FILES
# =========================================================
def filter_js_files(js_files):
    clean = []
    high_value = []

    for js in js_files:
        js_lower = js.lower()

        # remove garbage
        if any(bad in js_lower for bad in BAD_JS_PATTERNS):
            continue

        # classify
        if keyword_score(js) >= 4:
            high_value.append(js)

        clean.append(js)

    return clean, high_value


# =========================================================
# =========================================================
# 🔗 RECONSTRUCT CORRUPTED URLS
# =========================================================
def reconstruct_corrupted_url(url, domain):
    if not url:
        return url
    url_lower = url.lower()
    
    if "xn_params.txt" in url_lower:
        idx = url_lower.find("xn_params.txt")
        rel_path = url[idx + len("xn_params.txt"):]
        if not rel_path.startswith("/"):
            rel_path = "/" + rel_path
        return f"https://{domain}{rel_path}"
        
    elif url_lower.startswith("http:///home/") or url_lower.startswith(":////home/"):
        if domain in url_lower:
            idx = url_lower.find(domain)
            rel_path = url[idx + len(domain):]
            if not rel_path.startswith("/"):
                rel_path = "/" + rel_path
            return f"https://{domain}{rel_path}"
            
    return url


# 🔗 NORMALIZE AND CLEAN ENDPOINT
# =========================================================
def normalize_and_clean_endpoint(ep):
    if not ep:
        return ep
    
    # Normalize directory dot segments (replace /./ with /)
    while "/./" in ep:
        ep = ep.replace("/./", "/")
        
    # Normalize double slashes in paths after the protocol
    if ep.startswith("https://"):
        ep = "https://" + ep[8:].replace("//", "/")
    elif ep.startswith("http://"):
        ep = "http://" + ep[7:].replace("//", "/")
        
    return ep


# 🔗 FILTER ENDPOINTS
# =========================================================
def filter_endpoints(endpoints, domain):
    clean = []

    # Common local Linux system directory prefixes to reject
    local_prefixes = ["/home/", "/tmp/", "/var/", "/etc/", "/opt/", "/usr/", "/bin/", "/lib/", "/sys/", "/proc/", "/dev/", "/root/"]

    # Junk variable extraction artifacts to discard
    junk_substrings = ["/undefined", "undefined.js", "/null/", "/null", "null.js"]

    for ep in endpoints:
        ep_lower = ep.lower()

        # remove garbage
        if any(bad in ep_lower for bad in EXCLUDED_EXTENSIONS):
            continue

        # Exclude JS variable extraction artifacts (null, undefined)
        if any(junk in ep_lower for junk in junk_substrings):
            continue

        # If it is a poisoned URL containing local paths, let's RECONSTRUCT it!
        if "xn_params.txt" in ep_lower or ":////home/" in ep_lower or ":///home/" in ep_lower:
            ep = reconstruct_corrupted_url(ep, domain)
            
        # Apply normalization to clean dot segments and double slashes
        ep = normalize_and_clean_endpoint(ep)
        ep_lower = ep.lower()

        # keep in-scope: full URLs containing domain OR absolute paths
        if domain in ep_lower or ep.startswith("/"):
            # Exclude local filesystem absolute paths
            if ep.startswith("/") and any(ep_lower.startswith(pref) for pref in local_prefixes):
                continue
            # Additional defense check for local absolute paths hidden inside formatted URLs
            if any(f"/{pref.strip('/')}/" in ep_lower for pref in local_prefixes):
                continue
            clean.append(ep)

    return unique_list(clean)


# =========================================================
# 🧠 RISK SCORING
# =========================================================
def categorize_risk(endpoints):
    risk_map = {"HIGH": [], "MEDIUM": [], "LOW": []}
    
    for ep in endpoints:
        ep_lower = ep.lower()
        categorized = False
        
        for risk, keywords in RISK_KEYWORDS.items():
            if any(k in ep_lower for k in keywords):
                risk_map[risk].append(ep)
                categorized = True
                break
        
        if not categorized:
            risk_map["LOW"].append(ep)
            
    return risk_map


# =========================================================
# 🧠 MAIN FILTER FUNCTION
# =========================================================
def run_js_filter(domain, js_files, endpoints, paths):
    print("\n[+] JS Filtering & Intelligence (Risk Analysis)\n")

    # 1. JS filtering
    clean_js, high_js = filter_js_files(js_files)

    # 2. endpoint filtering
    clean_endpoints = filter_endpoints(endpoints, domain)

    # 3. Risk analysis
    risk_analysis = categorize_risk(clean_endpoints)

    # SAVE
    save_txt(f"{paths['js']}/js_filtered.txt", clean_js)
    save_txt(f"{paths['js']}/js_high_value.txt", high_js)

    save_txt(f"{paths['js']}/endpoints_filtered.txt", clean_endpoints)
    save_txt(f"{paths['js']}/endpoints_high_risk.txt", risk_analysis["HIGH"])
    save_txt(f"{paths['js']}/endpoints_medium_risk.txt", risk_analysis["MEDIUM"])
    
    save_json(f"{paths['js']}/risk_analysis.json", risk_analysis)

    # 4. Intelligence Tagging (High Interest)
    high_interest = []
    for ep in clean_endpoints:
        if any(k in ep.lower() for k in KEYWORDS):
            high_interest.append(ep)
    save_txt(f"{paths['js']}/endpoints_high_interest.txt", high_interest)

    # =========================================================
    # 📊 READABLE RISK SUMMARY
    # =========================================================
    print("-" * 50)
    print(f"🛡️ JS RISK ANALYSIS: {domain}")
    print("-" * 50)
    print(f"🧹 Clean JS Files:     {len(clean_js)}")
    print(f"⭐ High-Value JS:      {len(high_js)}")
    print(f"🔗 Total Endpoints:    {len(clean_endpoints)}")
    print("-" * 50)
    print(f"🔴 HIGH RISK:          {len(risk_analysis['HIGH'])}")
    print(f"🟡 MEDIUM RISK:        {len(risk_analysis['MEDIUM'])}")
    print(f"🟢 LOW RISK:           {len(risk_analysis['LOW'])}")
    print("-" * 50)

    if risk_analysis["HIGH"]:
        print("\n🚨 CRITICAL ENDPOINTS (HIGH RISK):")
        for ep in risk_analysis["HIGH"][:15]: # Show top 15
            print(f"   [!] {ep}")
        if len(risk_analysis["HIGH"]) > 15:
            print(f"   ... and {len(risk_analysis['HIGH']) - 15} more high-risk items")

    print("-" * 50 + "\n")

    return clean_js, high_js, clean_endpoints, risk_analysis["HIGH"]