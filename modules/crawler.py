import subprocess
import os
import re
import concurrent.futures
from config.settings import (
    KATANA_THREADS, KATANA_DEPTH, EXCLUDED_EXTENSIONS,
    HAKRAWLER_DEPTH, HAKRAWLER_THREADS,
    GAU_THREADS, GOSPIDER_DEPTH, GOSPIDER_THREADS
)
from config.tools import KATANA, HAKRAWLER, GAU, WAYBACKURLS, GOSPIDER
from core.utils import get_tool_timeout
from core.output import save_txt, unique_list, debug_log
from core.runner import run_command, run_command_with_input

def run_katana(targets, paths, debug=False, base_latency=5):
    if not targets:
        return [], []
    print("\n[+] Running Katana (Active Spidering)")
        
    input_file = f"{paths['endpoints']}/katana_targets.txt"
    output_file = f"{paths['endpoints']}/katana_raw.txt"
    
    save_txt(input_file, targets)
    
    # Run Katana headless with settings
    timeout = get_tool_timeout(base_latency, "heavy", item_count=len(targets))
    cmd = [KATANA, "-list", input_file, "-jc", "-kf", "all", "-c", str(KATANA_THREADS), "-d", str(KATANA_DEPTH), "-silent", "-o", output_file]
    run_command(cmd, timeout=timeout, debug_path=f"{paths['base']}/debug.txt", cwd=paths['endpoints'])
    
    js_files = set()
    endpoints = set()
    
    if os.path.exists(output_file):
        with open(output_file, 'r') as f:
            for line in f:
                url = line.strip()
                if not url:
                    continue
                
                # Global Exclusion Filter
                if any(bad in url.lower() for bad in EXCLUDED_EXTENSIONS):
                    continue

                if url.endswith(".js") or ".js?" in url:
                    js_files.add(url)
                else:
                    endpoints.add(url)
                    
    print(f"[+] Katana found {len(js_files)} JS files and {len(endpoints)} active endpoints")
    
    # 📝 SAVE HUMAN-READABLE REPORT
    with open(f"{paths['endpoints']}/katana_report.txt", "w") as f:
        f.write(f"🕷️ KATANA CRAWL REPORT\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"📂 JS Files: {len(js_files)}\n")
        f.write(f"🔗 Endpoints: {len(endpoints)}\n")
        f.write("-" * 60 + "\n")
        for ep in sorted(list(endpoints))[:50]: # Top 50
            f.write(f"• {ep}\n")
    
    return list(js_files), list(endpoints)

def run_hakrawler(targets, paths, debug=False, base_latency=5):
    if not targets:
        return [], []
    print("\n[+] Running Hakrawler (Fast Spidering)")
        
    input_file = f"{paths['endpoints']}/hakrawler_targets.txt"
    output_file = f"{paths['endpoints']}/hakrawler_raw.txt"
    
    save_txt(input_file, targets)
    
    # Run hakrawler reading from input_file
    timeout = get_tool_timeout(base_latency, "heavy", item_count=len(targets))
    input_data = "\n".join(targets) + "\n"
    cmd = [HAKRAWLER, "-d", str(HAKRAWLER_DEPTH), "-t", str(HAKRAWLER_THREADS), "-u"]
    lines = run_command_with_input(cmd, input_data, timeout=timeout, debug_path=f"{paths['base']}/debug.txt", cwd=paths['endpoints'])
    save_txt(output_file, lines)
    
    js_files = set()
    endpoints = set()
    
    if os.path.exists(output_file):
        with open(output_file, 'r') as f:
            for line in f:
                url = line.strip()
                if not url:
                    continue
                
                # Global Exclusion Filter
                if any(bad in url.lower() for bad in EXCLUDED_EXTENSIONS):
                    continue

                if url.endswith(".js") or ".js?" in url:
                    js_files.add(url)
                else:
                    endpoints.add(url)
                    
    print(f"[+] Hakrawler found {len(js_files)} JS files and {len(endpoints)} active endpoints")
    
    # 📝 SAVE HUMAN-READABLE REPORT
    with open(f"{paths['endpoints']}/hakrawler_report.txt", "w") as f:
        f.write(f"🕷️ HAKRAWLER CRAWL REPORT\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"📂 JS Files: {len(js_files)}\n")
        f.write(f"🔗 Endpoints: {len(endpoints)}\n")
        f.write("-" * 60 + "\n")
        for ep in sorted(list(endpoints))[:50]: # Top 50
            f.write(f"• {ep}\n")
    
    return list(js_files), list(endpoints)


# =========================================================
# 📡 PASSIVE URL COLLECTION — gau, waybackurls, gospider
# =========================================================

def _run_gau(domain, paths, base_latency=5):
    """Fetch archived URLs from AlienVault OTX, Wayback, Common Crawl via gau."""
    output_file = f"{paths['endpoints']}/gau_raw.txt"
    timeout = get_tool_timeout(base_latency, "deep")
    cmd = [GAU, "--threads", str(GAU_THREADS), domain]
    lines = run_command(cmd, timeout=timeout, debug_path=f"{paths['base']}/debug.txt", cwd=paths['endpoints'])
    lines = [l for l in lines if l.startswith("http")]
    save_txt(output_file, lines)
    print(f"  [gau]          {len(lines)} URLs")
    return lines


def _run_waybackurls(domain, paths, base_latency=5):
    """Fetch archived URLs from the Wayback Machine via waybackurls."""
    output_file = f"{paths['endpoints']}/waybackurls_raw.txt"
    timeout = get_tool_timeout(base_latency, "deep")
    cmd = [WAYBACKURLS]
    lines = run_command_with_input(cmd, f"{domain}\n", timeout=timeout, debug_path=f"{paths['base']}/debug.txt", cwd=paths['endpoints'])
    lines = [l for l in lines if l.startswith("http")]
    save_txt(output_file, lines)
    print(f"  [waybackurls]  {len(lines)} URLs")
    return lines


def _run_gospider(targets, paths, base_latency=5):
    """Active-crawl top targets with gospider and extract all discovered URLs."""
    output_file = f"{paths['endpoints']}/gospider_raw.txt"
    input_file  = f"{paths['endpoints']}/gospider_targets.txt"

    # We scan all passed targets (limit is handled upstream in main.py)
    capped = targets
    save_txt(input_file, capped)

    timeout = get_tool_timeout(base_latency, "heavy", item_count=len(capped))
    cmd = [GOSPIDER, "-S", input_file, "-d", str(GOSPIDER_DEPTH), "-t", str(GOSPIDER_THREADS), "-m", "15"]
    raw_lines = run_command(cmd, timeout=timeout, debug_path=f"{paths['base']}/debug.txt", cwd=paths['endpoints'])

    # gospider output can be "[url] - https://..." or plain URLs — extract with regex
    all_urls = []
    for line in raw_lines:
        found = re.findall(r'https?://[^\s\]"\'>]+', line)
        all_urls.extend(found)

    save_txt(output_file, all_urls)
    print(f"  [gospider]     {len(all_urls)} URLs")
    return all_urls


def run_url_collection(domain, targets, paths, base_latency=5):
    """
    Orchestrate gau, waybackurls, and gospider in parallel.
    Returns (js_files, endpoints) deduplicated and filtered.
    """
    print("\n[+] Passive URL Collection (gau | waybackurls | gospider)")

    # Run all three tools concurrently
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        fut_gau = pool.submit(_run_gau,         domain,  paths, base_latency)
        fut_wb  = pool.submit(_run_waybackurls,  domain,  paths, base_latency)
        fut_gs  = pool.submit(_run_gospider,     targets, paths, base_latency)

        gau_urls = fut_gau.result()
        wb_urls  = fut_wb.result()
        gs_urls  = fut_gs.result()

    all_raw  = unique_list(gau_urls + wb_urls + gs_urls)

    js_files  = set()
    endpoints = set()

    for url in all_raw:
        if not url.startswith("http"):
            continue
        # Global exclusion filter
        if any(bad in url.lower() for bad in EXCLUDED_EXTENSIONS):
            continue
        if url.endswith(".js") or ".js?" in url:
            js_files.add(url)
        else:
            endpoints.add(url)

    # ── Save outputs ──────────────────────────────────────────
    save_txt(f"{paths['endpoints']}/passive_urls.txt",      list(js_files | endpoints))
    save_txt(f"{paths['endpoints']}/passive_endpoints.txt", list(endpoints))
    save_txt(f"{paths['endpoints']}/passive_js.txt",        list(js_files))

    # ── Human-readable report ─────────────────────────────────
    with open(f"{paths['endpoints']}/passive_url_report.txt", "w") as f:
        f.write("📡 PASSIVE URL COLLECTION REPORT\n")
        f.write("=" * 60 + "\n\n")
        f.write("🔍 Source Breakdown:\n")
        f.write(f"  • gau:          {len(gau_urls)} URLs\n")
        f.write(f"  • waybackurls:  {len(wb_urls)} URLs\n")
        f.write(f"  • gospider:     {len(gs_urls)} URLs\n")
        f.write(f"\n📊 After Dedup & Filter:\n")
        f.write(f"  • JS Files:     {len(js_files)}\n")
        f.write(f"  • Endpoints:    {len(endpoints)}\n")
        f.write("\n" + "-" * 60 + "\n")
        f.write("🔗 Sample Endpoints (top 50):\n")
        for ep in sorted(list(endpoints))[:50]:
            f.write(f"  • {ep}\n")

    print(f"[+] Merged → {len(js_files)} JS files + {len(endpoints)} endpoints (saved to passive_urls.txt)")

    return list(js_files), list(endpoints)
