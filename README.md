# 🎯 Advanced Security Reconnaissance Framework (v1.0)

A professional-grade, high-performance security enumeration engine designed for deep reconnaissance and automated vulnerability discovery. This framework moves beyond simple subdomain listing by implementing a recursive intelligence layer that extracts secrets and endpoints from JavaScript assets.

## 🚀 Key Features

*   **Intelligence Feedback Loop**: Automatically extracts and probes new subdomains discovered inside JavaScript code and HTML comments.
*   **Deep JS Intelligence**: 
    *   Traceability mapping (Mapping endpoints/secrets back to source files).
    *   Parallelized extraction engine using `jsluice` and `xnLinkFinder`.
    *   Custom Regex Engine for sensitive secrets (AWS, Firebase, Slack, JWT).
*   **Smart Scoring & Ranking**: Automatically identifies "Top Targets" based on technology stack, status codes, and keyword risk.
*   **Modular Architecture**: Fully configurable via `config/settings.py`.
*   **Visual Intelligence**: Automated screenshots and reporting using `gowitness`.

## 🛠️ Integrated Toolset

| Phase | Tools |
| :--- | :--- |
| **Subdomains** | Amass, Subfinder, Findomain, Chaos, Assetfinder, crt.sh, PureDNS |
| **HTTP Probing** | httpx |
| **Crawling** | Katana, Gospider |
| **JS Analysis** | jsluice, xnLinkFinder, GAU |
| **Fuzzing** | Arjun, x8 |
| **Vulnerability** | Nuclei |

## 🏁 Usage

```bash
python3 main.py -d example.com
