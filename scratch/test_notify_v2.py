import sys
import os

# Add the project root to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.notifications import send_notification, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID

if __name__ == "__main__":
    print(f"Token: {TELEGRAM_BOT_TOKEN}")
    print(f"Chat ID: {TELEGRAM_CHAT_ID}")
    
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print("Error: Missing credentials!")
        sys.exit(1)
        
    domain = "test.com"
    message = f"🚀 *Test Start*\n🎯 Target: `{domain}`"
    print(f"Sending message: {message}")
    
    result = send_notification(message)
    print(f"Result: {result}")
