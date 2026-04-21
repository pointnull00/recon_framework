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

from core.scoring import rank_targets
from modules.screenshots import run_screenshots
from modules.nuclei_scan import run_nuclei
from modules.crawler import run_katana

# =========================================================
# 🚀 MAIN PIPELINE
# =========================================================
def main(domain):
    print(f"\n🎯 Target: {domain}\n")

    # ---------------------------------
    # 📁 OUTPUT STRUCTURE
    # ---------------------------------
    paths = create_output_structure(domain)

    # ---------------------------------
    # 🌐 SUBDOMAIN ENUMERATION
    # ---------------------------------
    subs = enumerate_subdomains(domain, paths, debug=True)

    save_txt(f"{paths['subdomains']}/all.txt", subs)

    print(f"\n[🔥] FINAL UNIQUE SUBDOMAINS: {len(subs)}\n")

    # ---------------------------------
    # 🌐 HTTPX PROBE + SCORING
    # ---------------------------------
    http_results = run_httpx(subs, paths)

    # rank targets
    ranked = rank_targets(http_results)

    save_json(f"{paths['httpx']}/ranked.json", ranked)

    # extract top targets
    top_targets = [r["url"] for r in ranked[:10]]

    print("\n🔥 Top Targets:")
    for r in ranked[:10]:
        print(f"{r['score']} → {r['url']}")

    # ---------------------------------
    # 🕷️ KATANA ACTIVE CRAWLING
    # ---------------------------------
    katana_js, katana_ep = run_katana(top_targets, paths)

    # ---------------------------------
    # 📜 JS ENUMERATION
    # ---------------------------------
    js_files, endpoints, secrets = run_js_enum(
        domain,
        top_targets,
        paths
    )
    
    # MERGE ACTIVE + PASSIVE
    js_files = unique_list(js_files + katana_js)
    endpoints = unique_list(endpoints + katana_ep)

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
            if netloc and domain in netloc:
                new_subs.add(netloc)
    
    discovered_new = [s for s in new_subs if s not in subs]
    if discovered_new:
        print(f"[+] Found {len(discovered_new)} NEW subdomains inside JS code!")
        for s in discovered_new: print(f"    ⭐ {s}")
        # Add to main list and save
        subs = unique_list(subs + discovered_new)
        save_txt(f"{paths['subdomains']}/all.txt", subs)
        
        # Re-run a light probe for these new targets to see if they are alive
        new_http = run_httpx(discovered_new, paths)
        http_results += new_http
        
        # Re-rank targets
        ranked = rank_targets(http_results)
        top_targets = [r["url"] for r in ranked[:15]] # Increase limit slightly
    #----------------------------------
    # PARAM DISCOVERY 
    #----------------------------------
    all_params, scored_params = run_param_discovery(
    domain,
    clean_endpoints,
    top_targets,
    paths)

    #----------------------------------
    # nuclei 
    nuclei_targets = []

    # top hosts
    nuclei_targets += top_targets

    # high-value endpoints
    nuclei_targets += high_ep

    # endpoints with params
    param_urls = [p["endpoint"] for p in scored_params if p["params"]]

    nuclei_targets += param_urls

    # remove duplicates
    nuclei_targets = list(set(nuclei_targets))
    # nuclei
    nuclei_results = run_nuclei(nuclei_targets, paths, debug=True)
    #----------------------------------
    # screenshots
    # screenshots
    run_screenshots(top_targets, paths, debug=True)
    #----------------------------------
    # ---------------------------------
    # 📊 FINAL SUMMARY (OPTIONAL NOW)
    # ---------------------------------
    print("\n📊 FINAL SUMMARY")
    print(f"- Subdomains: {len(subs)}")
    print(f"- Alive targets: {len(http_results)}")
    print(f"- JS files: {len(js_files)}")
    print(f"- High-value JS: {len(high_js)}")
    print(f"- Endpoints: {len(endpoints)}")
    print(f"- High-value endpoints: {len(high_ep)}")
    print(f"- Secrets: {len(secrets)}")
    print(f"- Score Params: {len(scored_params)}\n")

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
        "secrets": len(secrets)
    }
    generate_summary(domain, paths, stats)
    print(f"[+] Summary report generated: {paths['base']}/summary.txt")


# =========================================================
# 🏁 ENTRY
# =========================================================
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-d", "--domain", required=True, help="Target domain")

    args = parser.parse_args()

    main(args.domain)