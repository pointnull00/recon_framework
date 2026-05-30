
import re
import tempfile
import os
import json
import shutil
from urllib.parse import urlparse
from core.output import save_txt, save_json, unique_list, clean_data, debug_log
from core.utils import get_tool_timeout
from core.scoring import score_params, keyword_score
from config.settings import ARJUN_THREADS, X8_THREADS, PARAMSPIDER_TIMEOUT
from config.tools import ARJUN, X8, PARAMSPIDER, UNFURL
from core.runner import run_command


# =========================================================
# 🔧 RUN COMMAND
# =========================================================



# =========================================================
# 🔗 EXTRACT PARAMS FROM URL
# =========================================================
def extract_params_from_urls(urls):
    if not urls:
        return []
    print("[+] Extracting params from URLs passively (unfurl)")
    params = set()
    
    if not urls:
        return []
        
    fd, tmp_path = tempfile.mkstemp()
    with os.fdopen(fd, 'w') as f:
        for u in urls:
            f.write(f"{u}\n")
            
    try:
        cmd = [UNFURL, "keys", tmp_path]
        res_lines = run_command(cmd, timeout=30, cwd=os.path.dirname(tmp_path))
        for line in res_lines:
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
def run_arjun(targets, paths, base_latency=5, custom_wordlist=None):
    print("[+] Running Arjun (Bulk Mode)")
    
    timeout = get_tool_timeout(base_latency, "heavy")

    found_params = set()
    if not targets:
        return []

    fd_in, tmp_in = tempfile.mkstemp()
    fd_out, tmp_out = tempfile.mkstemp()
    os.close(fd_out)  # We only need the path; the tool writes to it by name
    
    with os.fdopen(fd_in, 'w') as f:
        for t in targets:
            f.write(f"{t}\n")
            
    try:
        # Pass 1: Custom Intelligent Wordlist (GET & JSON)
        if custom_wordlist and os.path.exists(custom_wordlist):
            print("  -> Pass 1: Intelligent Wordlist (GET)")
            run_command([ARJUN, "-i", tmp_in, "-oJ", f"{tmp_out}_custom", "-w", custom_wordlist, "-t", str(ARJUN_THREADS), "-q"], timeout=timeout * 5)
            
            print("  -> Pass 2: Intelligent Wordlist (JSON Body)")
            run_command([ARJUN, "-i", tmp_in, "-oJ", f"{tmp_out}_custom_json", "-m", "JSON", "-w", custom_wordlist, "-t", str(ARJUN_THREADS), "-q"], timeout=timeout * 5)
            
            for out_file in [f"{tmp_out}_custom", f"{tmp_out}_custom_json"]:
                if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
                    with open(out_file, 'r') as f:
                        try:
                            data = json.load(f)
                            for target_url, info in data.items():
                                if "params" in info:
                                    for p in info["params"]: found_params.add(p)
                        except: pass
                    os.remove(out_file)

        # Pass 3: Default Tool Wordlist (GET)
        print("  -> Pass 3: Default Tool Wordlist (GET)")
        run_command([ARJUN, "-i", tmp_in, "-oJ", tmp_out, "-t", str(ARJUN_THREADS), "-q"], timeout=timeout * 10, cwd=paths['params'])
        
        # Read the JSON output
        if os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 0:
            try:
                with open(tmp_out, 'r') as f:
                    data = json.load(f)
                save_json(f"{paths['params']}/arjun_raw.json", data)
                    
                for target_url, info in data.items():
                    if "params" in info:
                        for p in info["params"]:
                            found_params.add(p)
            except Exception:
                pass
    except Exception as e:
        print(f"[-] Arjun exception: {e}")
    finally:
        if os.path.exists(tmp_in): os.remove(tmp_in)
        if os.path.exists(tmp_out): os.remove(tmp_out)

    return list(found_params)


# =========================================================
# 🚀 RUN X8 (THE SPEED KING)
# =========================================================
def run_x8(targets, paths, base_latency=5, custom_wordlist=None):
    print("[+] Running x8 (Bulk Mode)")
    
    timeout = get_tool_timeout(base_latency, "heavy")
    
    found_params = set()
    if not targets:
        return []

    fd_in, tmp_in = tempfile.mkstemp()
    fd_out, tmp_out = tempfile.mkstemp()
    os.close(fd_out)  # We only need the path; the tool writes to it by name
    
    with os.fdopen(fd_in, 'w') as f:
        for t in targets:
            f.write(f"{t}\n")
            
    try:
        # Pass 1 & 2: Custom Intelligent Wordlist (GET & POST)
        if custom_wordlist and os.path.exists(custom_wordlist):
            print("  -> Pass 1: Intelligent Wordlist (GET)")
            run_command([X8, "-u", tmp_in, "-o", f"{tmp_out}_custom", "-O", "json", "-w", custom_wordlist, "--disable-progress-bar", "-W", str(X8_THREADS)], timeout=timeout * 5)
            
            print("  -> Pass 2: Intelligent Wordlist (POST Body)")
            run_command([X8, "-u", tmp_in, "-o", f"{tmp_out}_custom_post", "-O", "json", "-w", custom_wordlist, "-X", "POST", "--disable-progress-bar", "-W", str(X8_THREADS)], timeout=timeout * 5)
            
            for out_file in [f"{tmp_out}_custom", f"{tmp_out}_custom_post"]:
                if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
                    with open(out_file, 'r') as f:
                        content = f.read()
                        matches = re.findall(r'"found_params":\[(.*?)\]', content)
                        for m in matches:
                            if m.strip():
                                params = [p.strip().strip('"\'') for p in m.split(',')]
                                for p in params:
                                    if p: found_params.add(p)
                    os.remove(out_file)

        # Pass 3: Default Tool Wordlist
        print("  -> Pass 3: Default Tool Wordlist (GET)")
        run_command([X8, "-u", tmp_in, "-o", tmp_out, "-O", "json", "--disable-progress-bar", "-W", str(X8_THREADS)], timeout=timeout * 5, cwd=paths['params'])
        
        if os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 0:
            try:
                # Save identifiable raw output securely handling arbitrary JSON
                shutil.copy(tmp_out, f"{paths['params']}/x8_raw.json")
                
                with open(tmp_out, 'r') as f:
                    content = f.read()
                    matches = re.findall(r'"found_params":\[(.*?)\]', content)
                    for m in matches:
                        if m.strip():
                            params = [p.strip().strip('"\'') for p in m.split(',')]
                            for p in params:
                                if p:
                                    found_params.add(p)
            except Exception:
                pass
    except Exception as e:
        print(f"[-] x8 exception: {e}")
    finally:
        if os.path.exists(tmp_in): os.remove(tmp_in)
        if os.path.exists(tmp_out): os.remove(tmp_out)

    return list(found_params)


# =========================================================
# 🕸️ RUN PARAMSPIDER (ARCHIVE MINING)
# =========================================================
def run_paramspider(domain, paths, base_latency=5):
    if not domain:
        return []
    print(f"[+] Running ParamSpider for {domain}")
    
    found_urls = []
    out_file = f"{paths['params']}/paramspider.txt"
    
    try:
        timeout = max(PARAMSPIDER_TIMEOUT, get_tool_timeout(base_latency, "deep"))  # Use setting as floor
        
        # Use run_command_shell to avoid zombie processes and pipeline hangs
        from core.runner import run_command_shell
        cmd_string = f"{PARAMSPIDER} -d {domain} --stream"
        
        lines = run_command_shell(
            cmd_string, 
            timeout=timeout, 
            debug_path=f"{paths['base']}/debug.txt", 
            cwd=paths['params']
        )
        
        # Parse stdout
        for line in lines:
            line = line.strip()
            # Tightened URL extraction to avoid progress bars or status messages
            if line.startswith("http") and domain in line:
                found_urls.append(line)
        
        # Fallback: ParamSpider might write its results to a file
        results_file = f"{paths['params']}/results/{domain}.txt"
        if os.path.exists(results_file):
            with open(results_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("http") and domain in line:
                        found_urls.append(line)
            # Cleanup the results folder
            shutil.rmtree(f"{paths['params']}/results", ignore_errors=True)
            
        found_urls = unique_list(found_urls)
        
        # If no URLs were found, debug log
        if not found_urls:
            debug_log(f"ParamSpider returned no URLs.", f"{paths['base']}/debug.txt")

        # Save results (even if empty, to show the tool ran)
        save_txt(out_file, found_urls)
            
    except Exception as e:
        print(f"[-] ParamSpider error: {e}")
        debug_log(f"ParamSpider Exception: {e}", f"{paths['base']}/debug.txt")
        
    return found_urls


# =========================================================
# 📚 WORDLIST-BASED PARAM GUESSING (SMART)
# =========================================================
COMMON_PARAMS = [
    # Core IDOR, Business Logic & Data retrieval
    "id", "user", "username", "email", "account", "profile", "order", "cart", 
    "number", "customer", "role", "group", "item", "product", "category",
    "client_id", "account_id", "user_id", "org_id", "shop_id", "invoice_id", 
    "ticket_id", "receipt_id", "transaction", "ref", "reference", "amount", 
    "price", "discount", "coupon", "promo", "wallet_id", "member_id", "emp_id",
    
    # Auth, Tokens & Secrets
    "token", "auth", "key", "api_key", "secret", "password", "pass", "pwd", 
    "session", "cookie", "jwt", "admin", "login", "credential", "signature",
    "passwd", "pin", "api_token", "auth_token", "access_token", "refresh_token", 
    "client_secret", "secret_key", "public_key", "private_key", "cert", "certificate",
    
    # LFI, Path Traversal & File Inclusion
    "file", "path", "folder", "dir", "document", "doc", "root", "pg", 
    "style", "pdf", "template", "include", "layout", "page", "view",
    "file_name", "file_path", "filepath", "document_id", "doc_id", "img", 
    "image", "video", "media", "download", "load", "import", "export", "source", "src",
    
    # SSRF, Open Redirect & Network
    "url", "redirect", "return", "next", "uri", "continue", "window", 
    "to", "out", "site", "domain", "host", "callback", "target", "dest", "destination",
    "link", "host_url", "ping", "ip", "address", "host_name", "domain_name", 
    "endpoint", "req", "request", "fetch", "forward", "proxy", "proxy_url",
    
    # SQLi, NoSQLi, Filtering & Search
    "search", "query", "q", "sort", "filter", "limit", "offset", "type", 
    "action", "action_id", "row", "col", "start", "end", "date",
    "sort_by", "order_by", "asc", "desc", "keyword", "term", "q_search", "search_term", 
    "fields", "expand", "include_docs", "exclude", "page_size", "per_page", 
    "max", "min", "start_date", "end_date", "from", "lang", "locale", "jsonp", "cb",
    
    # RCE, Debug, Config & Admin
    "config", "setup", "debug", "test", "mode", "env", "version", "v",
    "admin_id", "role_id", "is_admin", "superuser", "privilege", "cmd", 
    "exec", "command", "run", "eval", "execute", "daemon", "service", "system"
]


def guess_params(endpoints):
    guessed = set()

    for ep in endpoints:
        try:
            parsed = urlparse(ep)
            # 1. Native extraction of query params (fallback for unfurl)
            if parsed.query:
                for param_pair in parsed.query.split('&'):
                    if '=' in param_pair:
                        guessed.add(param_pair.split('=')[0].lower())
                    else:
                        guessed.add(param_pair.lower())

            # 2. Intelligent guessing based on URL path segments
            segments = [s.lower() for s in parsed.path.split('/') if s]
            for segment in segments:
                # Remove file extensions
                clean_seg = segment.split('.')[0]
                
                # Exact match against common params
                if clean_seg in COMMON_PARAMS:
                    guessed.add(clean_seg)
                
                # Plural to ID guessing (e.g., /users/ -> user_id)
                if clean_seg.endswith('s') and clean_seg[:-1] + '_id' in COMMON_PARAMS:
                    guessed.add(clean_seg[:-1] + '_id')
                    
                # Direct id guessing (e.g., /user/ -> user_id)
                if clean_seg + '_id' in COMMON_PARAMS:
                    guessed.add(clean_seg + '_id')
        except:
            pass

    return list(guessed)


# =========================================================
# 🧠 MAIN PARAM DISCOVERY
# =========================================================
def run_param_discovery(domain, endpoints, top_targets, paths, base_latency=5):
    print("\n[+] Parameter Discovery (PRO)\n")

    # 1. Passive Discovery
    url_params = extract_params_from_urls(endpoints)
    ps_urls = run_paramspider(domain, paths, base_latency=base_latency)
    
    # ---------------------------------------------
    # 💀 DEAD-URL FILTERING (CROSS-REFERENCE HOSTS)
    # ---------------------------------------------
    alive_hosts = set()
    for t in top_targets:
        try:
            parsed_host = urlparse(t).netloc
            if parsed_host:
                alive_hosts.add(parsed_host)
            else:
                alive_hosts.add(t) # Fallback if no protocol
        except: pass

    filtered_ps_urls = []
    for u in ps_urls:
        try:
            if urlparse(u).netloc in alive_hosts:
                filtered_ps_urls.append(u)
        except: pass

    ps_urls = filtered_ps_urls
    print(f"[+] Filtered ParamSpider URLs to {len(ps_urls)} active targets.")
    
    ps_params = extract_params_from_urls(ps_urls)
    guessed_params = guess_params(endpoints)

    # 2. Build Custom Wordlist from Passive Intelligence
    custom_params = unique_list(url_params + ps_params + guessed_params)
    custom_wordlist_path = f"{paths['params']}/custom_wordlist.txt"
    save_txt(custom_wordlist_path, custom_params)
    print(f"[+] Saved {len(custom_params)} intelligent params to feed into active fuzzers")

    # 3. Preserve ParamSpider URLs for Vulnerability Scanning!
    # By merging them into endpoints, they get scored and passed to Nuclei
    if ps_urls:
        endpoints = unique_list(endpoints + ps_urls)

    # 4. Active Discovery (Feeding the Custom Wordlist)
    arjun_params = run_arjun(top_targets, paths, base_latency=base_latency, custom_wordlist=custom_wordlist_path)
    x8_params = run_x8(top_targets, paths, base_latency=base_latency, custom_wordlist=custom_wordlist_path)

    # 5. Merge all discovered params
    all_params = unique_list(custom_params + arjun_params + x8_params)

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
    save_txt(f"{paths['params']}/all_params_clean.txt", clean_data(all_params))
    save_json(f"{paths['params']}/scored_params.json", scored_targets)

    # 📝 SAVE HUMAN-READABLE PARAMETER REPORT
    with open(f"{paths['params']}/parameter_report.txt", "w") as f:
        f.write(f"🎯 PARAMETER DISCOVERY REPORT: {domain}\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"📦 Total Unique Parameters Found: {len(all_params)}\n")
        f.write("-" * 60 + "\n")
        f.write(", ".join(all_params[:50])) # Show first 50
        if len(all_params) > 50:
            f.write(f" ... and {len(all_params) - 50} more\n")
        f.write("\n\n")

        f.write("🔥 TOP SCORED ENDPOINTS (WITH PARAMS)\n")
        f.write("=" * 60 + "\n")
        for st in scored_targets[:30]: # Top 30
            if st["params"]:
                f.write(f"Endpoint: {st['endpoint']}\n")
                f.write(f"Params:   {', '.join(st['params'])}\n")
                f.write(f"Score:    {st['score']}\n")
                f.write("-" * 30 + "\n")

    print(f"[+] Total params found: {len(all_params)}")
    print(f"[+] High-value endpoints: {len(scored_targets)}")

    return all_params, scored_targets