import requests
from bs4 import BeautifulSoup
import urllib.parse
import time

def test_ddg_details():
    # Let's try different user-agents or standard parameters
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Referer": "https://duckduckgo.com/",
    }
    
    # Try the lite version or the html version
    # Lite version is often much simpler and less prone to js/cookies checks
    url_lite = "https://lite.duckduckgo.com/lite/"
    
    print(f"[*] Testing DDG Lite POST Search: {url_lite}")
    try:
        # DDG Lite uses POST or GET with q
        # Let's try GET first
        params = {"q": "site:example.com"}
        r = requests.get(url_lite, params=params, headers=headers, timeout=10)
        print(f"[+] Status: {r.status_code}")
        soup = BeautifulSoup(r.text, 'html.parser')
        
        # In DDG Lite, results are table rows or links
        links = []
        for a in soup.find_all('a'):
            href = a.get('href', '')
            if href.startswith('http') and not 'duckduckgo.com' in href:
                links.append(href)
            elif '/l/?kh=' in href:
                # Handle redirect
                parsed = urllib.parse.urlparse(href)
                queries = urllib.parse.parse_qs(parsed.query)
                if 'uddg' in queries:
                    links.append(queries['uddg'][0])
                    
        print(f"[+] Found {len(links)} links on DDG Lite:")
        for l in links[:5]:
            print(f"  - {l}")
            
    except Exception as e:
        print(f"[!] Error: {e}")

if __name__ == "__main__":
    test_ddg_details()
