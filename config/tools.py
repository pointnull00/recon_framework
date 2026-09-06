import os

# =========================================================
# ⚙️ TOOL PATH CONFIGURATION
# =========================================================

# --- Base Directories ---
GO_BIN = "/home/akram/go/bin"
LOCAL_BIN = "/home/akram/.local/bin"

# --- Subdomain Discovery ---
SUBFINDER = "subfinder" # Usually in path
ASSETFINDER = "assetfinder" # Usually in path
FINDOMAIN = "findomain"      # Usually in path
CHAOS = f"{GO_BIN}/chaos"
AMASS = "amass" # Usually in path
SUBSCRAPER = "/opt/subscraper/subscraper.py"
KNOCKPY = "knockpy"          # Python package
PUREDNS = f"{GO_BIN}/puredns"
DNSX = f"{GO_BIN}/dnsx"
SHUFFLEDNS = f"{GO_BIN}/shuffledns"
ALTERX = f"{GO_BIN}/alterx"

# --- URL & JS Collection ---
GAU = f"{GO_BIN}/gau"
WAYBACKURLS = f"{GO_BIN}/waybackurls"
GETJS = f"{GO_BIN}/getJS"
SUBJS = f"{GO_BIN}/subjs"
KATANA = f"{GO_BIN}/katana"
GOSPIDER = "gospider"
HAKRAWLER = "hakrawler"
WAYMORE = f"{LOCAL_BIN}/waymore"
URLFINDER = f"{GO_BIN}/urlfinder"

# --- Analysis & Vulnerability ---
JSLUICE = f"{GO_BIN}/jsluice"
JSLEAK = f"{GO_BIN}/jsleak"
SOURCEMAPPER = f"{GO_BIN}/sourcemapper"
SUBDOMAINIZER = "/opt/SubDomainizer/SubDomainizer.py"
XNLINKFINDER = f"{LOCAL_BIN}/xnLinkFinder"
NUCLEI = "nuclei"            # Usually in path
GOWITNESS = "gowitness"
NOMORE403 = f"{GO_BIN}/nomore403"

# --- Parameter & API Discovery ---
PARAMSPIDER = "paramspider"
ARJUN = "arjun"
X8 = "x8"
KR = "kr"
UNFURL = f"{GO_BIN}/unfurl"
ANEW = f"{GO_BIN}/anew"
QSREPLACE = f"{GO_BIN}/qsreplace"

# --- HTTP Probing ---
HTTPX = f"{GO_BIN}/httpx"

# --- Port Scanning ---
NAABU = "naabu"

# --- WAF Detection ---
WAFW00F = "wafw00f"

# --- GitHub Recon ---
GITHUB_SUBDOMAINS = "/opt/github-search/github-subdomains.py"
GITHUB_ENDPOINTS = "/opt/github-search/github-endpoints.py"
GITHUB_SECRETS = "/opt/github-search/github-secrets.py"

# --- Helper List for Validation ---
REQUIRED_TOOLS = [
    SUBFINDER, ASSETFINDER, FINDOMAIN, CHAOS, AMASS, PUREDNS, DNSX, SHUFFLEDNS, ALTERX,
    GAU, WAYBACKURLS, GETJS, SUBJS, KATANA, GOSPIDER, HAKRAWLER, WAYMORE, URLFINDER,
    JSLUICE, JSLEAK, SOURCEMAPPER, SUBDOMAINIZER, XNLINKFINDER, NUCLEI, ARJUN, X8, KR, UNFURL, ANEW, QSREPLACE,
    HTTPX, GITHUB_SUBDOMAINS, GITHUB_ENDPOINTS, GITHUB_SECRETS, NAABU,
    WAFW00F, GOWITNESS, NOMORE403
]
