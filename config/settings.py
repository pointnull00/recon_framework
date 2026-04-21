# =========================================================
# ⚙️ GLOBAL TOOL SETTINGS - PRODUCTION MODE
# =========================================================

# --- Subdomain Enumeration ---
AMASS_TIMEOUT = 10           # 10 minutes for thorough discovery
AMASS_MAX_DNS_QUERIES = 200  # Higher limit for brute force
PUREDNS_RESOLVERS = "/tmp/resolvers.txt"
SUBFINDER_TIMEOUT = 300       # 5 minutes
FINDOMAIN_THREADS = 50        # High performance
KNOCKPY_TIMEOUT = 30         # 10 minutes
KNOCKPY_THREADS = 20          # High performance
CRTSH_TIMEOUT = 30           # crt.sh can be slow but has great data

# --- Passive Collection ---
GAU_THREADS = 20              # Faster URL collection

# --- HTTP Probing (httpx) ---
HTTPX_THREADS = 100           # Probing is fast, can handle more threads
HTTPX_TIMEOUT = 15            # Standard timeout
HTTPX_RETRIES = 2             # Retry once for stability

# --- Crawling (Katana / Gospider) ---
KATANA_THREADS = 20           # Higher concurrency
KATANA_DEPTH = 5              # Deeper crawl
GOSPIDER_DEPTH = 3            # Deeper crawl
GOSPIDER_THREADS = 40         # High performance

# --- JavaScript Analysis ---
JSLUICE_THREADS = 40          # High performance parsing
XNLINKFINDER_TIMEOUT = 200   # 20 minutes for very deep scans
XNLINKFINDER_DEPTH = 3        # Standard depth

# --- Screenshots ---
GOWITNESS_THREADS = 10        # Browser instances are heavy, keep moderate

# --- Vulnerability Scanning (Nuclei) ---
NUCLEI_TIMEOUT = 30         # 1 hour - MUST be high for full scans
NUCLEI_CONCURRENCY = 50       # High performance
NUCLEI_RATE_LIMIT = 150       # Adjust if getting blocked
NUCLEI_RETRIES = 1            # Standard retries

# --- Parameter Discovery ---
ARJUN_THREADS = 20            # Faster discovery
X8_THREADS = 20               # Faster discovery
