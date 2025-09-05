#!/usr/bin/env python3
"""
Initialize Real Network Security Monitoring
Clears test data and sets up monitoring with your actual network hosts
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager
from security_monitor import NetworkSecurityMonitor, SecurityEvent
from datetime import datetime
import sqlite3

def clear_test_data():
    """Clear test security events"""
    print("🧹 Clearing test security data...")
    
    db_manager = DatabaseManager()
    conn = sqlite3.connect(db_manager.db_path)
    cursor = conn.cursor()
    
    # Clear test events
    cursor.execute("DELETE FROM security_events")
    cursor.execute("DELETE FROM host_movement_log") 
    cursor.execute("DELETE FROM arp_history")
    
    conn.commit()
    conn.close()
    
    print("✅ Test data cleared")

def initialize_real_monitoring():
    """Initialize monitoring with real network data"""
    print("🛡️  INITIALIZING REAL NETWORK SECURITY MONITORING")
    print("=" * 50)
    
    # Clear test data first
    clear_test_data()
    
    # Initialize components
    db_manager = DatabaseManager()
    security_monitor = NetworkSecurityMonitor(db_manager)
    
    # Get real hosts from database
    hosts = db_manager.get_all_hosts()
    print(f"📊 Found {len(hosts)} real network hosts")
    
    # Initialize known hosts with real data
    security_monitor.known_hosts = {}
    for host in hosts:
        ip = host['ip_address']
        mac = host.get('mac_address', '')
        
        if mac and mac != '00:00:00:00:00:00':
            security_monitor.known_hosts[ip] = {
                'mac_address': mac,
                'last_seen': datetime.now(),
                'network': security_monitor._get_network_segment(ip),
                'vendor': host.get('vendor', 'Unknown'),
                'hostname': host.get('hostname', 'Unknown')
            }
    
    print(f"✅ Initialized with {len(security_monitor.known_hosts)} hosts with MAC addresses")
    
    # Show network breakdown
    networks = {}
    vendors = {}
    
    for host in hosts:
        # Network segments
        ip = host['ip_address']
        if ip.startswith('192.168.0.'):
            net = '192.168.0.x'
        elif ip.startswith('192.168.1.'):
            net = '192.168.1.x'
        elif ip.startswith('127.'):
            net = 'localhost'
        else:
            net = 'other'
        networks[net] = networks.get(net, 0) + 1
        
        # Vendor breakdown
        vendor = host.get('vendor', 'Unknown')
        if vendor and vendor != 'Unknown':
            vendors[vendor] = vendors.get(vendor, 0) + 1
    
    print(f"\n📊 Network Segments:")
    for net, count in sorted(networks.items()):
        print(f"   {net:<15} {count:>3} hosts")
    
    print(f"\n🏢 Top Vendors:")
    sorted_vendors = sorted(vendors.items(), key=lambda x: x[1], reverse=True)
    for vendor, count in sorted_vendors[:10]:
        print(f"   {vendor:<30} {count:>2} hosts")
    
    # Create an initial baseline security event
    baseline_event = SecurityEvent(
        event_type="MONITORING_STARTED",
        severity="LOW",
        source_ip="system",
        mac_address="system",
        description=f"Real network monitoring initialized with {len(hosts)} hosts",
        timestamp=datetime.now(),
        network_segment="all",
        additional_data={
            'total_hosts': len(hosts),
            'hosts_with_mac': len(security_monitor.known_hosts),
            'networks': networks,
            'top_vendors': dict(sorted_vendors[:5])
        }
    )
    
    security_monitor.log_security_event(baseline_event)
    
    print(f"\n✅ Real network security monitoring initialized!")
    print(f"🌐 Dashboard: http://localhost:8080/security")
    print(f"📈 Monitoring {len(security_monitor.known_hosts)} devices with MAC addresses")
    
    # Show some real hosts for verification
    print(f"\n📋 Sample Monitored Devices:")
    sample_hosts = list(security_monitor.known_hosts.items())[:10]
    for ip, info in sample_hosts:
        vendor = info['vendor'][:25] if info['vendor'] != 'Unknown' else 'Unknown'
        print(f"   📱 {ip:<15} {info['mac_address']:<17} {vendor}")
    
    if len(security_monitor.known_hosts) > 10:
        print(f"   ... and {len(security_monitor.known_hosts) - 10} more devices")

if __name__ == "__main__":
    initialize_real_monitoring()
