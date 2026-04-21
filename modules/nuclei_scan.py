import subprocess
from core.output import save_txt, debug_log
import os
from config.settings import NUCLEI_TIMEOUT, NUCLEI_CONCURRENCY, NUCLEI_RATE_LIMIT, NUCLEI_RETRIES


# =========================================================
# 🚀 NUCLEI MODULE (SMART + LOW NOISE)
# =========================================================
def run_nuclei(targets, paths, debug=False):
    print("\n[+] Running Nuclei (Smart Scan)\n")

    if not targets:
        print("[!] No targets for nuclei")
        return []

    # output files
    targets_file = f"{paths['fuzzing']}/nuclei_targets.txt"
    results_file = f"{paths['fuzzing']}/nuclei_results.txt"

    # save targets
    with open(targets_file, "w") as f:
        for t in targets:
            f.write(t + "\n")

    try:
        # ✅ SMART Nuclei command with direct output saving from settings
        cmd = [
            "nuclei",
            "-l", targets_file,
            "-severity", "medium,high,critical",
            "-rl", str(NUCLEI_RATE_LIMIT),
            "-c", str(NUCLEI_CONCURRENCY),
            "-timeout", "5",      # per-request timeout (seconds)
            "-retries", str(NUCLEI_RETRIES),
            "-mhe", "10",
            "-silent",
            "-no-color",
            "-o", results_file
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=NUCLEI_TIMEOUT
        )

        # ✅ Read results from file since nuclei saved them there
        output_lines = []
        if os.path.exists(results_file):
            with open(results_file, "r") as f:
                output_lines = [line.strip() for line in f if line.strip()]

        if debug:
            debug_log("nuclei stdout", result.stdout)
            debug_log("nuclei stderr", result.stderr)

        print(f"[+] Nuclei findings: {len(output_lines)}")

        return output_lines

    except Exception as e:
        print(f"[!] Nuclei error: {e}")
        return []