import os
import json
from datetime import datetime


# ----------------------------
# 📁 CREATE DIRECTORY STRUCTURE
# ----------------------------
def create_output_structure(domain, base_path=None):
    if base_path:
        base = os.path.abspath(f"{base_path}/{domain}")
    else:
        base = os.path.abspath(f"output/{domain}")

    paths = {
        "base": base,
        "subdomains": f"{base}/subdomains",
        "httpx": f"{base}/httpx",
        "js": f"{base}/js",
        "params": f"{base}/params",
        "fuzzing": f"{base}/fuzzing",
        "endpoints": f"{base}/endpoints",
        "ports": f"{base}/ports"
    }

    for path in paths.values():
        os.makedirs(path, exist_ok=True)

    return paths


# ----------------------------
# 💾 SAVE TEXT
# ----------------------------
def save_txt(path, data):
    with open(path, "w") as f:
        if not data:
            f.write("# No results found for this tool/phase.\n")
        else:
            for line in data:
                f.write(str(line).strip() + "\n")


# ----------------------------
# 💾 SAVE JSON
# ----------------------------
def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=4)


# ----------------------------
# 📊 GENERATE SUMMARY
# ----------------------------
def generate_summary(domain, paths, stats):
    summary_path = f"{paths['base']}/summary.txt"

    with open(summary_path, "w") as f:
        f.write(f"🎯 RECON REPORT: {domain}\n")
        f.write("=" * 60 + "\n")
        f.write(f"📅 Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 60 + "\n\n")

        f.write("📊 QUANTITATIVE RESULTS\n")
        f.write("-" * 30 + "\n")
        f.write(f"🔹 Unique Subdomains:    {stats.get('subdomains', 0)}\n")
        f.write(f"🔹 Open Ports Found:     {stats.get('ports', 0)}\n")
        f.write(f"🔹 Alive HTTP Hosts:    {stats.get('alive', 0)}\n")
        f.write(f"🔹 JS Files Discovered: {stats.get('js_files', 0)}\n")
        f.write(f"🔹 Unique Endpoints:    {stats.get('endpoints', 0)}\n")
        f.write(f"🔹 Secrets Found:       {stats.get('secrets', 0)}\n")
        f.write(f"🔹 Parameters Found:    {stats.get('params', 0)}\n")
        f.write(f"🔹 Cloud Assets:        {stats.get('cloud_assets', 0)}\n")
        f.write(f"🔹 Nuclei Findings:     {stats.get('nuclei', 0)}\n\n")

        safety = stats.get("safety", {})
        if safety:
            f.write("🛡️ SAFETY & RISK PROFILE\n")
            f.write("-" * 30 + "\n")
            f.write(f"Recommendation: {safety.get('recommendation', 'UNKNOWN').upper()}\n")
            f.write(f"WAF Presence:   {safety.get('waf_ratio', 0)*100:.0f}%\n")
            if safety.get("wafs"):
                f.write(f"Detected WAFs:  {', '.join(safety.get('wafs'))}\n")
            f.write("\n")

        if stats.get("nuclei", 0) > 0:
            f.write("🔥 VULNERABILITIES FOUND (NUCLEI)\n")
            f.write("-" * 30 + "\n")
            results_file = f"{paths['fuzzing']}/nuclei_results.txt"
            if os.path.exists(results_file):
                with open(results_file, "r") as nf:
                    for line in nf.readlines()[:10]: # Top 10
                        f.write(f"• {line.strip()}\n")
            f.write("\n")

        f.write("🚀 TOP PRIORITIZED TARGETS\n")
        f.write("-" * 30 + "\n")
        top_targets = stats.get("top_targets", [])
        if top_targets:
            for i, t in enumerate(top_targets[:10], 1):
                f.write(f"{i}. {t}\n")
        else:
            f.write("No high-value targets identified.\n")

        f.write("\n📂 OUTPUT DIRECTORY\n")
        f.write("-" * 30 + "\n")
        f.write(f"Location: {os.path.abspath(paths['base'])}\n")
        f.write("\n" + "=" * 60 + "\n")
        f.write("Recon Complete. Hack the Planet!\n")


# ----------------------------
# 🧹 CLEAN + UNIQUE
# ----------------------------
def unique_list(data):
    return sorted(set(data))


def clean_data(data):
    """
    Remove empty lines, strip whitespace, and normalize data.
    """
    if not data:
        return []
        
    cleaned = []
    for item in data:
        if item:
            item = str(item).strip()
            if item:
                cleaned.append(item)
                
    return sorted(list(set(cleaned)))


# ----------------------------
# 🧠 FILTER IN-SCOPE
# ----------------------------
def filter_scope(urls, domain):
    return [u for u in urls if domain in u]

from config.settings import DEBUG_MODE


def debug_log(message, path=None):
    """
    Print debug message + optionally save to file
    """

    if not DEBUG_MODE:
        return

    print(f"[DEBUG] {message}")

    if path:
        try:
            with open(path, "a") as f:
                f.write(message + "\n")
        except Exception:
            pass