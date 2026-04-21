import re
from core.output import save_txt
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
# 🎯 PRIORITIZE ENDPOINTS
# =========================================================
def prioritize_endpoints(endpoints):
    high = []
    normal = []

    for ep in endpoints:
        if keyword_score(ep) >= 4:
            high.append(ep)
        else:
            normal.append(ep)

    return high, normal


# =========================================================
# 🧠 MAIN FILTER FUNCTION
# =========================================================
def run_js_filter(domain, js_files, endpoints, paths):
    print("\n[+] JS Filtering & Intelligence\n")

    # 1. JS filtering
    clean_js, high_js = filter_js_files(js_files)

    # 2. endpoint filtering
    clean_endpoints = filter_endpoints(endpoints, domain)

    # 3. prioritization
    high_ep, normal_ep = prioritize_endpoints(clean_endpoints)

    # SAVE
    save_txt(f"{paths['js']}/js_clean.txt", clean_js)
    save_txt(f"{paths['js']}/js_high_value.txt", high_js)

    save_txt(f"{paths['js']}/endpoints_clean.txt", clean_endpoints)
    save_txt(f"{paths['js']}/endpoints_high.txt", high_ep)

    print(f"[+] Clean JS: {len(clean_js)}")
    print(f"[+] High-value JS: {len(high_js)}")
    print(f"[+] Clean endpoints: {len(clean_endpoints)}")
    print(f"[+] High-value endpoints: {len(high_ep)}")

    return clean_js, high_js, clean_endpoints, high_ep