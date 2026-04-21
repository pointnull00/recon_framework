import os

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path)


def get_output_paths(domain):
    base = f"output/{domain}"
    paths = {
        "base": base,
        "js": f"{base}/js",
        "params": f"{base}/params",
        "fuzz": f"{base}/fuzz"
    }

    for p in paths.values():
        ensure_dir(p)

    return paths