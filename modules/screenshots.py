import subprocess
import os
from core.output import debug_log
from config.settings import GOWITNESS_THREADS


# =========================================================
# 📸 SCREENSHOT MODULE (gowitness)
# =========================================================
def run_screenshots(targets, paths, debug=False):
    print("\n[+] Taking Screenshots (gowitness)\n")

    if not targets:
        print("[!] No targets for screenshots")
        return

    output_dir = f"{paths['base']}/screenshots"
    os.makedirs(output_dir, exist_ok=True)

    targets_file = f"{output_dir}/targets.txt"

    # save targets
    with open(targets_file, "w") as f:
        for t in targets:
            f.write(t + "\n")

    try:
        cmd = [
            "gowitness",
            "scan", "file",
            "-f", targets_file,
            "-s", output_dir,
            "--threads", str(GOWITNESS_THREADS),
            "--write-jsonl"
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True
        )

        if debug:
            debug_log("gowitness stdout", result.stdout)
            debug_log("gowitness stderr", result.stderr)

        print(f"[+] Screenshots saved in: {output_dir}")
        print(f"[+] Open report.html for visual view\n")

    except Exception as e:
        print(f"[!] Screenshot error: {e}")