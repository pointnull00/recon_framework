import subprocess
import json
from core.output import save_txt, save_json, debug_log
from core.scoring import score_http_target
from config.settings import HTTPX_RETRIES, HTTPX_THREADS
from core.utils import get_tool_timeout

# =========================================================
# ⚙️ RUN HTTPX
# =========================================================
def run_httpx(subdomains, paths, debug=False, suffix="", base_latency=5):
    print("\n[+] Running httpx (deep probe + scoring)")
    
    timeout = get_tool_timeout(base_latency, "medium")

    input_file = f"{paths['httpx']}/input{suffix}.txt"
    output_file = f"{paths['httpx']}/raw{suffix}.json"

    # save input
    save_txt(input_file, subdomains)

    cmd = f"""/home/akram/go/bin/httpx -l {input_file} \
        -json \
        -silent \
        -title \
        -tech-detect \
        -status-code \
        -content-length \
        -follow-redirects \
        -timeout {timeout} \
        -retries {HTTPX_RETRIES} \
        -threads {HTTPX_THREADS} \
        -o {output_file}
    """

    try:
        subprocess.run(cmd, shell=True)
    except Exception as e:
        debug_log(f"[httpx error] {e}")
        return []

    return parse_httpx(output_file, paths, debug, suffix)


# =========================================================
# 📊 PARSE + SCORE
# =========================================================
def parse_httpx(file_path, paths, debug=False, suffix=""):
    results = []

    try:
        with open(file_path, "r") as f:
            for line in f:
                try:
                    data = json.loads(line.strip())

                    record = {
                        "url": data.get("url"),
                        "status_code": data.get("status_code"),
                        "title": data.get("title", ""),
                        "tech": data.get("tech", []),
                        "length": data.get("content_length", 0),
                    }

                    # 🧠 SCORING
                    record["score"] = score_http_target(record)

                    results.append(record)

                except Exception:
                    continue

    except Exception as e:
        debug_log(f"[parse error] {e}")

    # ----------------------------
    # SAVE CLEAN OUTPUT
    # ----------------------------
    save_json(f"{paths['httpx']}/results{suffix}.json", results)

    # ----------------------------
    # SORT BY SCORE
    # ----------------------------
    ranked = sorted(results, key=lambda x: x["score"], reverse=True)

    save_json(f"{paths['httpx']}/ranked{suffix}.json", ranked)

    # ----------------------------
    # EXTRACT URLS
    # ----------------------------
    alive_urls = [r["url"] for r in ranked if r.get("url")]

    save_txt(f"{paths['httpx']}/alive{suffix}.txt", alive_urls)

    # 📝 SAVE HUMAN-READABLE ALIVE REPORT
    with open(f"{paths['httpx']}/alive_report{suffix}.txt", "w") as f:
        f.write(f"🌐 HTTP ALIVE REPORT\n")
        f.write("=" * 60 + "\n\n")
        for r in ranked:
            f.write(f"URL:    {r['url']}\n")
            f.write(f"SCORE:  {r['score']}\n")
            f.write(f"STATUS: {r['status_code']}\n")
            f.write(f"TITLE:  {r.get('title', 'N/A')}\n")
            f.write(f"TECH:   {', '.join(r.get('tech', []))}\n")
            f.write("-" * 40 + "\n")

    print(f"[+] httpx: {len(results)} alive HTTP targets")

    # ----------------------------
    # PRINT TOP TARGETS
    # ----------------------------
    print("\n🔥 Top Targets:")
    for r in ranked[:10]:
        print(f"{r['score']} → {r['url']}")

    return ranked


# =========================================================
# 🎯 GET TOP TARGETS FOR NEXT STAGE
# =========================================================
def get_top_targets(ranked, limit=10):
    return [r["url"] for r in ranked[:limit]]