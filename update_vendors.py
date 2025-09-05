#!/usr/bin/env python3
"""
Update vendor information for all hosts in the database
"""

from database import DatabaseManager
from scanner import NetworkScanner

def update_vendors():
    """Update vendor information for all hosts"""
    print("🔄 Updating vendor information for all hosts...")
    
    # Initialize components
    db_manager = DatabaseManager()
    scanner = NetworkScanner(db_manager)
    
    # Get all hosts
    hosts = db_manager.get_all_hosts()
    updated_count = 0
    
    for host in hosts:
        if host.get('mac_address'):
            # Get vendor for this MAC address
            vendor = scanner.get_vendor_from_mac(host['mac_address'])
            
            # Update if different from current vendor
            current_vendor = host.get('vendor')
            if vendor != current_vendor and vendor != "Unknown":
                print(f"📝 Updating {host['ip_address']}: {host['mac_address']} -> {vendor}")
                
                # Update in database
                db_manager.update_host_vendor(host['ip_address'], vendor)
                updated_count += 1
    
    print(f"✅ Updated vendor information for {updated_count} hosts")

if __name__ == "__main__":
    update_vendors()
