import re
from core.output import save_txt, save_json
from core.scoring import keyword_score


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
# ❌ BAD ENDPOINT PATTERNS
# =========================================================
BAD_ENDPOINTS = [
    ".png", ".jpg", ".jpeg", ".svg", ".css",
    ".woff", ".ttf", ".ico"
]


# =========================================================
# 🛡️ RISK CATEGORIES
# =========================================================
RISK_KEYWORDS = {
    "HIGH": [".env", "config", "setup", "admin", "debug", "sql", "password", "secret", "private", "internal"],
    "MEDIUM": ["api", "v1", "v2", "graphql", "auth", "login", "user", "upload", "download"],
    "LOW": ["static", "assets", "img", "css", "js", "fonts"]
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
# 🔗 FILTER ENDPOINTS
# =========================================================
def filter_endpoints(endpoints, domain):
    clean = []

    for ep in endpoints:
        ep_lower = ep.lower()

        # remove garbage
        if any(bad in ep_lower for bad in BAD_ENDPOINTS):
            continue

        # keep only in-scope
        if domain not in ep and not ep.startswith("/"):
            continue

        clean.append(ep)

    return list(set(clean))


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
    save_txt(f"{paths['js']}/js_clean.txt", clean_js)
    save_txt(f"{paths['js']}/js_high_value.txt", high_js)

    save_txt(f"{paths['js']}/endpoints_clean.txt", clean_endpoints)
    save_txt(f"{paths['js']}/endpoints_high_risk.txt", risk_analysis["HIGH"])
    save_txt(f"{paths['js']}/endpoints_medium_risk.txt", risk_analysis["MEDIUM"])
    
    save_json(f"{paths['js']}/risk_analysis.json", risk_analysis)

    print(f"[+] Clean JS: {len(clean_js)}")
    print(f"[+] High-value JS: {len(high_js)}")
    print(f"[+] Clean endpoints: {len(clean_endpoints)}")
    print(f"    🔥 High Risk:   {len(risk_analysis['HIGH'])}")
    print(f"    ⚡ Medium Risk: {len(risk_analysis['MEDIUM'])}")

    return clean_js, high_js, clean_endpoints, risk_analysis["HIGH"]