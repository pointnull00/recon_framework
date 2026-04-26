import subprocess
import os
from core.output import save_txt, unique_list
from config.settings import KATANA_THREADS, KATANA_DEPTH, EXCLUDED_EXTENSIONS, HAKRAWLER_DEPTH, HAKRAWLER_THREADS

def run_cmd(cmd):
    try:
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

def run_katana(targets, paths, debug=False):
    print("\n[+] Running Katana (Active Spidering)")
    
    if not targets:
        return [], []
        
    input_file = f"{paths['endpoints']}/katana_targets.txt"
    output_file = f"{paths['endpoints']}/katana_raw.txt"
    
    save_txt(input_file, targets)
    
    # Run Katana headless with settings
    cmd = f"/home/akram/go/bin/katana -list {input_file} -jc -kf all -c {KATANA_THREADS} -d {KATANA_DEPTH} -silent -o {output_file}"
    run_cmd(cmd)
    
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

def run_hakrawler(targets, paths, debug=False):
    print("\n[+] Running Hakrawler (Fast Spidering)")
    
    if not targets:
        return [], []
        
    input_file = f"{paths['endpoints']}/hakrawler_targets.txt"
    output_file = f"{paths['endpoints']}/hakrawler_raw.txt"
    
    save_txt(input_file, targets)
    
    # Run hakrawler reading from input_file
    cmd = f"cat {input_file} | hakrawler -d {HAKRAWLER_DEPTH} -t {HAKRAWLER_THREADS} -u > {output_file}"
    run_cmd(cmd)
    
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
