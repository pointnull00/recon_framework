import subprocess
import json
from core.output import save_json, save_txt, debug_log
from core.scoring import score_http_target
from config.settings import HTTPX_THREADS, HTTPX_TIMEOUT, HTTPX_RETRIES


# =========================================================
# ⚙️ RUN HTTPX
# =========================================================
def run_httpx(subdomains, paths, debug=False):
    print("\n[+] Running httpx (deep probe + scoring)")

    input_file = f"{paths['httpx']}/input.txt"
    output_file = f"{paths['httpx']}/raw.json"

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
        -timeout {HTTPX_TIMEOUT * 10} \
        -retries {HTTPX_RETRIES} \
        -threads {HTTPX_THREADS} \
        -o {output_file}
    """

    try:
        subprocess.run(cmd, shell=True)
    except Exception as e:
        debug_log(f"[httpx error] {e}")
        return []

    return parse_httpx(output_file, paths, debug)


# =========================================================
# 📊 PARSE + SCORE
# =========================================================
def parse_httpx(file_path, paths, debug=False):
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
    save_json(f"{paths['httpx']}/results.json", results)

    # ----------------------------
    # SORT BY SCORE
    # ----------------------------
    ranked = sorted(results, key=lambda x: x["score"], reverse=True)

    save_json(f"{paths['httpx']}/ranked.json", ranked)

    # ----------------------------
    # EXTRACT URLS
    # ----------------------------
    alive_urls = [r["url"] for r in ranked if r.get("url")]

    save_txt(f"{paths['httpx']}/alive.txt", alive_urls)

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