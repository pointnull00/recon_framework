import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.utils import get_tool_timeout

def test_timeouts():
    print("--- Tool Timeout Scaling Test ---")
    
    # Test cases: (latency, tool_type, item_count)
    cases = [
        (2, "fast", 1),    # Subfinder (1 target, 2s latency)
        (2, "heavy", 1),   # Katana (1 target, 2s latency)
        (2, "heavy", 10),  # Katana (10 targets, 2s latency)
        (2, "heavy", 100), # Katana (100 targets, 2s latency)
        (5, "deep", 1),    # Nuclei (1 target, 5s latency)
        (5, "deep", 50),   # Nuclei (50 targets, 5s latency)
        (0.5, "medium", 1) # Fast target
    ]
    
    for lat, ttype, count in cases:
        timeout = get_tool_timeout(lat, ttype, item_count=count)
        print(f"Latency: {lat:3}s | Type: {ttype:7} | Items: {count:3} | Result: {timeout:4}s ({timeout/60:.1f}m)")

if __name__ == "__main__":
    test_timeouts()
