import subprocess
import os
from core.output import save_txt, unique_list
from config.settings import KATANA_THREADS, KATANA_DEPTH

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
                if url.endswith(".js") or ".js?" in url:
                    js_files.add(url)
                else:
                    endpoints.add(url)
                    
    print(f"[+] Katana found {len(js_files)} JS files and {len(endpoints)} active endpoints")
    return list(js_files), list(endpoints)
