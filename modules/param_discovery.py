import subprocess
import re
import tempfile
import os
import json
from core.output import save_txt, save_json, unique_list
from core.scoring import score_params, keyword_score
from config.settings import ARJUN_THREADS, X8_THREADS


# =========================================================
# 🔧 RUN COMMAND
# =========================================================
def run_cmd(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout
    except:
        return ""


# =========================================================
# 🔗 EXTRACT PARAMS FROM URL
# =========================================================
def extract_params_from_urls(urls):
    print("[+] Extracting params from URLs passively (unfurl)")
    params = set()
    
    if not urls:
        return []
        
    fd, tmp_path = tempfile.mkstemp()
    with os.fdopen(fd, 'w') as f:
        for u in urls:
            f.write(f"{u}\n")
            
    try:
        output = run_cmd(f"cat {tmp_path} | /home/akram/go/bin/unfurl keys")
        for line in output.splitlines():
            if line.strip():
                params.add(line.strip())
    except:
        pass
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    return list(params)


# =========================================================
# 🤖 RUN ARJUN
# =========================================================
def run_arjun(targets):
    print("[+] Running Arjun (Bulk Mode)")

    found_params = set()
    if not targets:
        return []

    fd_in, tmp_in = tempfile.mkstemp()
    fd_out, tmp_out = tempfile.mkstemp()
    
    with os.fdopen(fd_in, 'w') as f:
        for t in targets:
            f.write(f"{t}\n")
            
    try:
        # Run arjun in bulk mode taking URLs from tmp_in and saving JSON to tmp_out
        run_cmd(f"arjun -i {tmp_in} -oJ {tmp_out} -t {ARJUN_THREADS} -q")
        
        # Read the JSON output
        if os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 0:
            with open(tmp_out, 'r') as f:
                data = json.load(f)
                
            for target_url, info in data.items():
                if "params" in info:
                    for p in info["params"]:
                        found_params.add(p)
    except Exception as e:
        pass
    finally:
        if os.path.exists(tmp_in):
            os.remove(tmp_in)
        if os.path.exists(tmp_out):
            os.remove(tmp_out)

    return list(found_params)


# =========================================================
# 🚀 RUN X8 (THE SPEED KING)
# =========================================================
def run_x8(targets):
    print("[+] Running x8 (Bulk Mode)")
    
    found_params = set()
    if not targets:
        return []

    fd_in, tmp_in = tempfile.mkstemp()
    fd_out, tmp_out = tempfile.mkstemp()
    
    with os.fdopen(fd_in, 'w') as f:
        for t in targets:
            f.write(f"{t}\n")
            
    try:
        run_cmd(f"x8 -u {tmp_in} -o {tmp_out} -O json --disable-progress-bar -t {X8_THREADS}")
        
        if os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 0:
            with open(tmp_out, 'r') as f:
                content = f.read()
                matches = re.findall(r'"found_params":\[(.*?)\]', content)
                for m in matches:
                    if m.strip():
                        params = [p.strip().strip('"\'') for p in m.split(',')]
                        for p in params:
                            if p:
                                found_params.add(p)
    except Exception as e:
        pass
    finally:
        if os.path.exists(tmp_in):
            os.remove(tmp_in)
        if os.path.exists(tmp_out):
            os.remove(tmp_out)

    return list(found_params)


# =========================================================
# 📚 WORDLIST-BASED PARAM GUESSING (SMART)
# =========================================================
COMMON_PARAMS = [
    "id", "user", "username", "email", "token",
    "auth", "key", "api_key", "file", "path",
    "redirect", "url", "next", "callback",
    "search", "query", "page", "limit"
]


def guess_params(endpoints):
    guessed = set()

    for ep in endpoints:
        for p in COMMON_PARAMS:
            if p in ep.lower():
                guessed.add(p)

    return list(guessed)


# =========================================================
# 🧠 MAIN PARAM DISCOVERY
# =========================================================
def run_param_discovery(domain, endpoints, top_targets, paths):
    print("\n[+] Parameter Discovery (PRO)\n")

    # 1. Extract existing params
    url_params = extract_params_from_urls(endpoints)

    # 2. Run Arjun & x8
    arjun_params = run_arjun(top_targets)
    x8_params = run_x8(top_targets)

    # 3. Guess params
    guessed_params = guess_params(endpoints)

    # 4. Merge
    all_params = unique_list(url_params + arjun_params + x8_params + guessed_params)

    # 5. Score per endpoint
    scored_targets = []

    for ep in endpoints:
        params_in_ep = []

        if "?" in ep:
            params_in_ep = [
                p.split("=")[0]
                for p in ep.split("?")[1].split("&")
            ]

        score = score_params(ep, params_in_ep)

        # bonus if sensitive keywords
        if keyword_score(ep) >= 4:
            score += 3

        scored_targets.append({
            "endpoint": ep,
            "params": params_in_ep,
            "score": score
        })

    scored_targets = sorted(scored_targets, key=lambda x: x["score"], reverse=True)

    # SAVE
    save_txt(f"{paths['params']}/all_params.txt", all_params)
    save_json(f"{paths['params']}/scored_params.json", scored_targets)

    print(f"[+] Total params found: {len(all_params)}")
    print(f"[+] High-value endpoints: {len(scored_targets)}")

    return all_params, scored_targets