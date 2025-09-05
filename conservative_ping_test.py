#!/usr/bin/env python3

"""
Conservative ping test script to check if hosts are actually responding
"""

import subprocess
import sys
from ping3 import ping

def conservative_ping_test(ip):
    """Ultra-conservative ping test - must pass ALL checks"""
    print(f"🔍 Testing {ip}...")
    
    # Test 1: ping3 library
    try:
        result = ping(ip, timeout=2)
        if result is None or result <= 0:
            print(f"  ❌ ping3 failed: {result}")
            return False
        print(f"  ✅ ping3 passed: {result:.2f}ms")
    except Exception as e:
        print(f"  ❌ ping3 exception: {e}")
        return False
    
    # Test 2: System ping
    try:
        result = subprocess.run(
            ['ping', '-c', '1', '-W', '2000', ip],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode != 0:
            print(f"  ❌ System ping failed: return code {result.returncode}")
            return False
        if 'time=' not in result.stdout:
            print(f"  ❌ System ping no time response")
            return False
        print(f"  ✅ System ping passed")
    except Exception as e:
        print(f"  ❌ System ping exception: {e}")
        return False
    
    # Test 3: Second ping to confirm consistency  
    try:
        result2 = ping(ip, timeout=1)
        if result2 is None or result2 <= 0:
            print(f"  ❌ Second ping failed: {result2}")
            return False
        print(f"  ✅ Second ping passed: {result2:.2f}ms")
    except Exception as e:
        print(f"  ❌ Second ping exception: {e}")
        return False
    
    print(f"  🎯 {ip} is DEFINITELY active")
    return True

def main():
    if len(sys.argv) > 1:
        test_ips = sys.argv[1:]
    else:
        # Test some common network IPs
        test_ips = [
            "192.168.0.1",  # Common router
            "192.168.1.1",  # Common router  
            "192.168.0.10", # Likely device
            "192.168.0.99", # Random IP
            "192.168.0.200", # Random IP
            "192.168.0.123", # Likely non-existent
            "192.168.0.199", # Likely non-existent
        ]
    
    print("🔬 Conservative Ping Test")
    print("=" * 40)
    
    active_hosts = []
    for ip in test_ips:
        if conservative_ping_test(ip):
            active_hosts.append(ip)
        print()
    
    print("📊 Results:")
    print(f"Active hosts: {len(active_hosts)}")
    for host in active_hosts:
        print(f"  ✅ {host}")

if __name__ == "__main__":
    main()
