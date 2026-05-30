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

# --- URL & JS Collection ---
GAU = f"{GO_BIN}/gau"
WAYBACKURLS = f"{GO_BIN}/waybackurls"
GETJS = f"{GO_BIN}/getJS"
SUBJS = f"{GO_BIN}/subjs"
KATANA = f"{GO_BIN}/katana"
GOSPIDER = "gospider"
HAKRAWLER = "hakrawler"

# --- Analysis & Vulnerability ---
JSLUICE = f"{GO_BIN}/jsluice"
XNLINKFINDER = f"{LOCAL_BIN}/xnLinkFinder"
NUCLEI = "nuclei"            # Usually in path
GOWITNESS = "gowitness"

# --- Parameter Discovery ---
PARAMSPIDER = "paramspider"
ARJUN = "arjun"
X8 = "x8"
UNFURL = f"{GO_BIN}/unfurl"
ANEW = f"{GO_BIN}/anew"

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
    SUBFINDER, ASSETFINDER, FINDOMAIN, CHAOS, AMASS, PUREDNS, DNSX,
    GAU, WAYBACKURLS, GETJS, SUBJS, KATANA, GOSPIDER, HAKRAWLER,
    JSLUICE, XNLINKFINDER, NUCLEI, ARJUN, X8, UNFURL, ANEW,
    HTTPX, GITHUB_SUBDOMAINS, GITHUB_ENDPOINTS, GITHUB_SECRETS, NAABU,
    WAFW00F, GOWITNESS
]
