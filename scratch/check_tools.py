import shutil
import subprocess

tools = [
    "subfinder", "assetfinder", "findomain", "chaos", "amass", 
    "knockpy", "puredns", "httpx", "gau", "waybackurls", 
    "katana", "gospider", "jsluice", "nuclei", "unfurl", 
    "arjun", "x8", "paramspider", "gowitness", "wafw00f"
]

print("🔍 Checking installed tools...\n")
missing = []

for tool in tools:
    path = shutil.which(tool)
    if path:
        print(f"[✅] {tool.ljust(15)} : {path}")
    else:
        # Check if it's in go/bin or common locations if which fails
        common_paths = [
            f"/home/akram/go/bin/{tool}",
            f"/home/akram/.local/bin/{tool}",
            f"/usr/local/bin/{tool}"
        ]
        found = False
        for p in common_paths:
            if shutil.os.path.exists(p):
                print(f"[✅] {tool.ljust(15)} : {p}")
                found = True
                break
        
        if not found:
            print(f"[❌] {tool.ljust(15)} : NOT FOUND")
            missing.append(tool)

# Special checks for python scripts/repos mentioned in modules
print("\n🔍 Checking repository-based tools...")
repos = {
    "subscraper": "/opt/subscraper/subscraper.py",
    "github-subdomains": "/opt/github-search/github-subdomains.py",
    "xnLinkFinder": "/home/akram/.local/bin/xnLinkFinder" # It was used as a binary in code
}

for name, path in repos.items():
    if shutil.os.path.exists(path):
         print(f"[✅] {name.ljust(15)} : {path}")
    else:
         print(f"[❌] {name.ljust(15)} : NOT FOUND")
         missing.append(name)

if missing:
    print(f"\n[!] WARNING: {len(missing)} tools are missing!")
else:
    print("\n[🎉] All tools are installed and ready!")
