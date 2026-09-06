import requests
from config.api_keys import TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID

# =========================================================
# 🔔 NOTIFICATION SYSTEM (TELEGRAM)
# =========================================================

def send_notification(message):
    """
    Sends a message to the Telegram bot.
    """
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        # Silently fail if no credentials are provided
        return False

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "Markdown"
    }

    try:
        response = requests.post(url, data=payload, timeout=10)
        if response.status_code != 200:
            print(f"❌ Telegram Error: {response.status_code} - {response.text}")
            return False
        return True
    except Exception as e:
        print(f"❌ Telegram Connection Error: {e}")
        return False


def notify_scan_start(domain):
    return send_notification(
        f"🚀 *Recon session started*\n"
        f"🎯 Target: `{domain}`"
    )


def notify_vuln_found(domain, vuln_count):
    return send_notification(
        f"🔥 *Vulnerability Found!*\n"
        f"🎯 Target: `{domain}`\n"
        f"⚠️ Findings: `{vuln_count}`"
    )


def notify_scan_complete(domain, stats):
    msg = (
        f"✅ *Recon Complete*\n"
        f"🎯 Target: `{domain}`\n\n"
        f"🔹 Subdomains: `{stats.get('subdomains', 0)}`\n"
        f"🔹 Alive: `{stats.get('alive', 0)}`\n"
        f"🔹 Nuclei Findings: `{stats.get('nuclei', 0)}`\n"
        f"🔹 Secrets: `{stats.get('secrets', 0)}`\n"
        f"🔹 Cloud Assets: `{stats.get('cloud_assets', 0)}`"
    )
    return send_notification(msg)
