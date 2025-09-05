#!/usr/bin/env python3

"""
Thorough database audit - remove ALL hosts that don't pass conservative ping test
"""

from database import DatabaseManager
from scanner import NetworkScanner
import sys

def audit_database():
    """Audit all hosts in database with conservative ping test"""
    print("🔍 Starting thorough database audit...")
    print("=" * 50)
    
    # Initialize components
    db_manager = DatabaseManager()
    scanner = NetworkScanner(db_manager)
    
    # Get all hosts
    hosts = db_manager.get_all_hosts()
    print(f"📊 Found {len(hosts)} hosts in database")
    
    if len(hosts) == 0:
        print("✅ Database is empty")
        return
    
    # Ask for confirmation
    if "--confirm" not in sys.argv:
        print("\n⚠️  This will test every host with conservative ping and remove non-responsive ones")
        response = input("Continue? (y/N): ")
        if response.lower() != 'y':
            print("❌ Cancelled")
            return
    
    active_hosts = []
    removed_hosts = []
    
    for i, host in enumerate(hosts, 1):
        ip = host['ip_address']
        progress = (i / len(hosts)) * 100
        print(f"🔍 Testing {ip} ({i}/{len(hosts)} - {progress:.1f}%)")
        
        # Use ultra-conservative ping test
        is_active = scanner.ping_host(ip)
        
        if is_active:
            print(f"  ✅ Active")
            active_hosts.append(ip)
        else:
            print(f"  ❌ No response - removing")
            # Remove from database
            db_manager.remove_host(ip)
            removed_hosts.append(ip)
    
    print("\n" + "=" * 50)
    print("✅ Audit complete!")
    print(f"📍 Active hosts: {len(active_hosts)}")
    print(f"🗑️  Removed hosts: {len(removed_hosts)}")
    print("=" * 50)
    
    if len(active_hosts) > 0:
        print("\n🟢 Confirmed active hosts:")
        for ip in sorted(active_hosts):
            print(f"  ✅ {ip}")

if __name__ == "__main__":
    audit_database()
