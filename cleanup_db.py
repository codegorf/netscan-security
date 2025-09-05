#!/usr/bin/env python3
"""
Database cleanup script to remove false positive hosts
"""

from database import DatabaseManager
from scanner import NetworkScanner
import sys

def cleanup_database():
    """Remove hosts that don't actually respond to ping"""
    print("🧹 Cleaning up database - removing non-responsive hosts...")
    
    db_manager = DatabaseManager()
    scanner = NetworkScanner(db_manager)
    
    # Get all hosts
    hosts = db_manager.get_all_hosts()
    print(f"📊 Found {len(hosts)} hosts in database")
    
    removed_count = 0
    verified_count = 0
    
    for host in hosts:
        ip = host['ip_address']
        print(f"🔍 Testing {ip}...", end=" ")
        
        # Test if host actually responds
        if scanner.ping_host(ip):
            print("✅ Active")
            verified_count += 1
        else:
            print("❌ No response - removing")
            # Remove from database
            import sqlite3
            conn = sqlite3.connect(db_manager.db_path)
            cursor = conn.cursor()
            
            # Delete ports first (foreign key constraint)
            cursor.execute("DELETE FROM ports WHERE host_id = ?", (host['id'],))
            # Delete host
            cursor.execute("DELETE FROM hosts WHERE id = ?", (host['id'],))
            
            conn.commit()
            conn.close()
            removed_count += 1
    
    print("\n" + "=" * 50)
    print(f"✅ Cleanup complete!")
    print(f"📍 Active hosts: {verified_count}")
    print(f"🗑️  Removed hosts: {removed_count}")
    print("=" * 50)

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--confirm":
        cleanup_database()
    else:
        print("⚠️  This will remove non-responsive hosts from the database.")
        print("Run with --confirm to proceed:")
        print("python cleanup_db.py --confirm")
