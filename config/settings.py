# =========================================================
# ⚙️ GLOBAL TOOL SETTINGS
# =========================================================

# --- Subdomain Enumeration ---
AMASS_TIMEOUT = 30            # seconds for amass enum -timeout
AMASS_MAX_DNS_QUERIES = 2000  # max DNS queries for amass active
PUREDNS_RESOLVERS = "/tmp/resolvers.txt"
SUBFINDER_TIMEOUT = 30        # subfinder -timeout
FINDOMAIN_THREADS = 20        # findomain --threads
KNOCKPY_TIMEOUT = 30         # knockpy --timeout
KNOCKPY_THREADS = 10          # knockpy --threads
CRTSH_TIMEOUT = 60            # requests.get timeout for crt.sh

# --- Passive Collection ---
GAU_THREADS = 10              # gau --threads

# --- HTTP Probing (httpx) ---
HTTPX_THREADS = 50            # httpx -threads
HTTPX_TIMEOUT = 10            # httpx -timeout (seconds)
HTTPX_RETRIES = 1             # httpx -retries

# --- Crawling (Katana / Gospider) ---
KATANA_THREADS = 10           # katana -c
KATANA_DEPTH = 3              # katana -d
GOSPIDER_DEPTH = 2            # gospider --depth
GOSPIDER_THREADS = 20         # gospider -t (not currently wired)

# --- JavaScript Analysis ---
JSLUICE_THREADS = 20          # jsluice -c
XNLINKFINDER_TIMEOUT = 600   # xnLinkFinder -t (seconds)
XNLINKFINDER_DEPTH = 3       # xnLinkFinder -d

# --- Screenshots ---
GOWITNESS_THREADS = 8         # gowitness --threads

# --- Vulnerability Scanning (Nuclei) ---
NUCLEI_TIMEOUT = 30           # subprocess timeout (seconds)
NUCLEI_CONCURRENCY = 25       # nuclei -c
NUCLEI_RATE_LIMIT = 100       # nuclei -rl
NUCLEI_RETRIES = 1            # nuclei -retries

# --- Parameter Discovery ---
ARJUN_THREADS = 10            # arjun -t
X8_THREADS = 10               # x8 -t
