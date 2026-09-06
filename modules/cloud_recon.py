import requests
from core.output import save_txt, debug_log

# =========================================================
# ☁️ CLOUD RECON MODULE (S3 / AZURE / GCP)
# =========================================================

def check_bucket(url, timeout=5):
    """
    Checks if a cloud bucket exists and is public.
    Returns status: 'public', 'protected', or None.
    """
    try:
        r = requests.get(url, timeout=timeout)
        
        # 200 OK -> Likely public and listable
        if r.status_code == 200:
            if "ListBucketResult" in r.text or "BlobList" in r.text:
                return "public"
            return "alive" # Exists but maybe not listable
            
        # 403 Forbidden -> Exists but protected
        if r.status_code == 403:
            return "protected"
            
        return None
    except:
        return None


from core.utils import get_tool_timeout

def run_cloud_recon(domain, paths, base_latency=5):
    print(f"\n[+] Running Cloud Recon for {domain}")
    
    http_timeout = min(5, max(3, base_latency))
    
    # Extract name part from domain (e.g., 'google' from 'google.com')
    name = domain.split(".")[0]
    
    suffixes = [
        "", "backup", "dev", "staging", "test", "prod", 
        "public", "static", "assets", "data", "files",
        "archive", "internal", "web", "docs", "apps",
        "api", "logs", "db", "sql", "storage", "cloud",
        "private", "secure", "content", "resources"
    ]
    
    # Common separators
    separators = ["", "-", "_", "."]
    
    results = []
    
    # Generate potential bucket names
    bucket_names = set()
    bucket_names.add(name)
    bucket_names.add(domain.replace(".", "-"))
    
    for s in suffixes:
        if not s: continue
        for sep in separators:
            bucket_names.add(f"{name}{sep}{s}")
            bucket_names.add(f"{domain.split('.')[0]}{sep}{s}")

    print(f"[?] Checking {len(bucket_names)} permutations across AWS, GCP, and Azure...")

    platforms = {
        "AWS S3": "https://{name}.s3.amazonaws.com",
        "GCP Storage": "https://storage.googleapis.com/{name}",
        "Azure Blob": "https://{name}.blob.core.windows.net"
    }

    for b_name in bucket_names:
        for p_name, p_url in platforms.items():
            url = p_url.format(name=b_name)
            status = check_bucket(url, timeout=http_timeout)
            
            if status:
                res = f"[{status.upper()}] {p_name}: {url}"
                print(f"    ⭐ {res}")
                results.append(res)

    # Always save output file (even if empty)
    cloud_dir = paths.get('cloud', paths['base'])
    save_txt(f"{cloud_dir}/cloud_assets.txt", results)

    if results:
        print(f"[+] Cloud Recon complete. Found {len(results)} assets.")
    else:
        print("[-] No cloud assets found.")

    return results
