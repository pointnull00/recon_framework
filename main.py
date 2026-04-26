import argparse

from modules.subdomains import enumerate_subdomains
from modules.httpx import run_httpx
from modules.js_enum import run_js_enum
from modules.js_filter import run_js_filter
from modules.param_discovery import run_param_discovery
from core.output import (
    create_output_structure,
    save_txt,
    save_json,
    unique_list,
    generate_summary,
    filter_scope
)
from core.utils import get_dynamic_timeout
from core.notifications import notify_scan_start, notify_vuln_found, notify_scan_complete
import re
from core.scoring import rank_targets
from modules.screenshots import run_screenshots
from modules.nuclei_scan import run_nuclei
from modules.crawler import run_katana, run_hakrawler
from modules.waf_detector import get_safety_profile
from modules.cloud_recon import run_cloud_recon
from modules.github_recon import github_endpoints, github_secrets

# =========================================================
# 🚀 MAIN PIPELINE
# =========================================================
def main(domain, output_dir=None, top_limit=10):
    print(f"\n🎯 Target: {domain}\n")
    print(f"[*] Sending start notification to Telegram...")
    notify_scan_start(domain)

    # ---------------------------------
    # 📁 OUTPUT STRUCTURE
    # ---------------------------------
    paths = create_output_structure(domain, output_dir)
    
    # ⏱️ DYNAMIC TIMEOUT CALCULATION
    # Use the first top target to calibrate the timeout
    target_for_timeout = f"https://{domain}" # Use main domain first
    dynamic_timeout = get_dynamic_timeout(target_for_timeout)

    # ---------------------------------
    # 🌐 SUBDOMAIN ENUMERATION
    # ---------------------------------
    subs = enumerate_subdomains(domain, paths, debug=False, base_latency=dynamic_timeout)

    save_txt(f"{paths['subdomains']}/all.txt", subs)

    print(f"\n[🔥] FINAL UNIQUE SUBDOMAINS: {len(subs)}\n")

    # ---------------------------------
    # ☁️ CLOUD RECON
    # ---------------------------------
    cloud_assets = run_cloud_recon(domain, paths, base_latency=dynamic_timeout)

    # ---------------------------------
    # 🌐 HTTPX PROBE + SCORING
    # ---------------------------------
    http_results = run_httpx(subs, paths, base_latency=dynamic_timeout)

    # rank targets
    ranked = rank_targets(http_results)

    save_json(f"{paths['httpx']}/ranked.json", ranked)

    # extract top targets based on user preference
    top_targets = [r["url"] for r in ranked[:top_limit]]

    print(f"\n🔥 Top {len(top_targets)} Targets (Ranked):")
    for r in ranked[:top_limit]:
        print(f"{r['score']} → {r['url']}")

    # ---------------------------------
    # 🛡️ WAF DETECTION & SAFETY PROFILE
    # ---------------------------------
    safety_profile = get_safety_profile(top_targets)
    
    # Dynamic Throttling
    # Defaults from settings are used unless we override here
    dynamic_rl = None
    dynamic_cc = None
    
    if safety_profile["recommendation"] == "safe":
        print("[!] High WAF presence detected. Switching to SAFE mode.")
        dynamic_rl = 20
        dynamic_cc = 10
    elif safety_profile["recommendation"] == "balanced":
        print("[!] WAFs detected. Switching to BALANCED mode.")
        dynamic_rl = 50
        dynamic_cc = 15

    # 📝 SAVE SAFETY REPORT
    with open(f"{paths['base']}/safety_report.txt", "w") as f:
        f.write(f"🛡️ SAFETY & WAF REPORT: {domain}\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"Risk Recommendation: {safety_profile['recommendation'].upper()}\n")
        f.write(f"WAF Detection Ratio: {safety_profile['waf_ratio']*100:.1f}%\n")
        f.write(f"Detected WAFs:       {', '.join(safety_profile['wafs']) if safety_profile['wafs'] else 'None'}\n\n")
        f.write("-" * 60 + "\n")
        f.write("Active Throttling:\n")
        f.write(f"• Rate Limit:  {dynamic_rl if dynamic_rl else 'Default'}\n")
        f.write(f"• Concurrency: {dynamic_cc if dynamic_cc else 'Default'}\n")

    # ⏱️ DYNAMIC TIMEOUT CALCULATION
    # Use the first top target to calibrate the timeout
    target_for_timeout = f"https://{domain}" # Use main domain first
    dynamic_timeout = get_dynamic_timeout(target_for_timeout)

    # ---------------------------------
    # 🕷️ KATANA & HAKRAWLER ACTIVE CRAWLING
    # ---------------------------------
    katana_js, katana_ep = run_katana(top_targets, paths)
    hakrawler_js, hakrawler_ep = run_hakrawler(top_targets, paths)

    # ---------------------------------
    # 📜 JS ENUMERATION
    # ---------------------------------
    js_files, endpoints, secrets, js_subs = run_js_enum(
        domain,
        top_targets,
        paths,
        base_latency=dynamic_timeout
    )
    
    # Update main subdomain list with those found in JS
    if js_subs:
        subs = unique_list(subs + js_subs)
        save_txt(f"{paths['subdomains']}/all.txt", subs)
    
    # 🐙 GITHUB RECON (ENDPOINTS & SECRETS)
    gh_endpoints = github_endpoints(domain, paths)
    gh_secrets = github_secrets(domain, paths)
    
    # MERGE ACTIVE + PASSIVE + GITHUB
    js_files = unique_list(js_files + katana_js + hakrawler_js)
    endpoints = unique_list(endpoints + katana_ep + hakrawler_ep + gh_endpoints)
    secrets = unique_list(secrets + gh_secrets)

    # ---------------------------------
    # 🧹 JS FILTERING
    # ---------------------------------
    clean_js, high_js, clean_endpoints, high_ep = run_js_filter(
        domain,
        js_files,
        endpoints,
        paths
    )

    # ---------------------------------
    # 🔄 INTELLIGENCE FEEDBACK LOOP
    # ---------------------------------
    print("\n[+] Intelligence Feedback Loop (checking for new subdomains)")
    from urllib.parse import urlparse
    new_subs = set()
    for ep in clean_endpoints:
        if ep.startswith("http"):
            netloc = urlparse(ep).netloc
            if ":" in netloc: netloc = netloc.split(":")[0] # Remove port
            
            # Stricter validation: must be a valid domain-like string
            if netloc and domain in netloc:
                # Clean junk characters common in malformed URLs
                clean_netloc = re.split(r'[?&#=/]', netloc)[0]
                if clean_netloc and domain in clean_netloc and not any(c in clean_netloc for c in "{}[]|\\^`<>"):
                    new_subs.add(clean_netloc.lower())
    
    discovered_new = [s for s in new_subs if s not in subs]
    if discovered_new:
        print(f"[+] Found {len(discovered_new)} NEW subdomains inside JS code!")
        for s in discovered_new: print(f"    ⭐ {s}")
        # Add to main list and save
        subs = unique_list(subs + discovered_new)
        save_txt(f"{paths['subdomains']}/all.txt", subs)
        
        # Re-run a light probe for these new targets to see if they are alive
        new_http = run_httpx(discovered_new, paths, suffix="_feedback", base_latency=dynamic_timeout)
        http_results += new_http
        
        # Save merged results back to disk so files stay up to date
        save_json(f"{paths['httpx']}/results.json", http_results)
        save_txt(f"{paths['httpx']}/alive.txt", [r["url"] for r in http_results])
        
        # Re-rank targets
        ranked = rank_targets(http_results)
        save_json(f"{paths['httpx']}/ranked.json", ranked)
        top_targets = [r["url"] for r in ranked[:top_limit + 5]] # Increase limit slightly for discovered assets
    #----------------------------------
    # PARAM DISCOVERY 
    #----------------------------------
    all_params, scored_params = run_param_discovery(
        domain,
        clean_endpoints,
        top_targets,
        paths,
        base_latency=dynamic_timeout
    )

    # ----------------------------------
    # 🎯 NUCLEI TARGET PREPARATION (WITH NORMALIZATION)
    # ----------------------------------
    nuclei_targets = []

    # 1. Add top hosts (these are absolute)
    nuclei_targets += top_targets

    # 2. Collect other discovery sources
    raw_endpoints = high_ep + [p["endpoint"] for p in scored_params if p["params"]]

    # 3. Normalize: Convert relative paths (/api/v1) to absolute URLs
    for ep in raw_endpoints:
        if ep.startswith("http"):
            nuclei_targets.append(ep)
        elif ep.startswith("/"):
            # Prepend all top targets to ensure we hit the right one
            for base in top_targets:
                clean_base = base.rstrip("/")
                clean_ep = ep.lstrip("/")
                nuclei_targets.append(f"{clean_base}/{clean_ep}")

    # remove duplicates
    nuclei_targets = list(set(nuclei_targets))
    # nuclei
    nuclei_results = run_nuclei(
        domain,
        nuclei_targets, 
        paths, 
        rate_limit=dynamic_rl, 
        concurrency=dynamic_cc, 
        debug=True,
        base_latency=dynamic_timeout
    )

    if nuclei_results:
        notify_vuln_found(domain, len(nuclei_results))
    #----------------------------------
    # screenshots
    # screenshots
    all_urls = [r["url"] for r in ranked]
    run_screenshots(all_urls, paths, debug=True)
    #----------------------------------
    # ---------------------------------
    # 📊 FINAL SUMMARY (OPTIONAL NOW)
    # ---------------------------------
    # ---------------------------------
    # 📊 FINAL SUMMARY
    # ---------------------------------
    print("=" * 60)
    print(f"🏁 SCAN COMPLETE: {domain}")
    print("=" * 60)
    print(f"📡 Subdomains Found:    {len(subs)}")
    print(f"✨ Alive Targets:        {len(http_results)}")
    print("-" * 60)
    print(f"📜 JavaScript Files:    {len(js_files)}")
    print(f"🔗 Endpoints:           {len(endpoints)}")
    print(f"🔥 High-Value Endpoints: {len(high_ep)}")
    print(f"🔑 Secrets Found:        {len(secrets)}")
    print("-" * 60)
    print(f"🎯 Scored Parameters:   {len(scored_params)}")
    print(f"🛡️ Nuclei Findings:     {len(nuclei_results)}")
    print("=" * 60 + "\n")

    # ---------------------------------
    # 📊 GENERATE FINAL SUMMARY FILE
    # ---------------------------------
    stats = {
        "subdomains": len(subs),
        "alive": len(http_results),
        "js_files": len(js_files),
        "endpoints": len(endpoints),
        "params": len(all_params),
        "nuclei": len(nuclei_results),
        "top_targets": top_targets,
        "secrets": len(secrets),
        "safety": safety_profile
    }
    generate_summary(domain, paths, stats)
    notify_scan_complete(domain, stats)
    print(f"[+] Summary report generated: {paths['base']}/summary.txt")


# =========================================================
# 🏁 ENTRY
# =========================================================
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-d", "--domain", required=True, help="Target domain")
    parser.add_argument("-o", "--output", help="Custom output directory")
    parser.add_argument("-t", "--top", type=int, default=10, help="Number of top targets to deep scan (default: 10)")

    args = parser.parse_args()

    main(args.domain, args.output, args.top)