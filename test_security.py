#!/usr/bin/env python3
"""
Security Monitor Test Script
Demonstrates the security monitoring capabilities
"""

import time
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager
from security_monitor import NetworkSecurityMonitor, SecurityEvent
from datetime import datetime

def test_security_monitor():
    """Test the security monitoring system"""
    print("🛡️  Testing Network Security Monitor")
    print("=" * 50)
    
    # Initialize components
    db_manager = DatabaseManager()
    security_monitor = NetworkSecurityMonitor(db_manager)
    
    print("✅ Security monitor initialized")
    
    # Test 1: Log some test security events
    print("\n🔍 Test 1: Logging test security events...")
    
    test_events = [
        SecurityEvent(
            event_type="NEW_DEVICE_DETECTED",
            severity="LOW",
            source_ip="192.168.1.100",
            mac_address="aa:bb:cc:dd:ee:ff",
            description="Test new device detected on network",
            timestamp=datetime.now(),
            network_segment="192.168.1.0/24",
            additional_data={"vendor": "Test Vendor"}
        ),
        SecurityEvent(
            event_type="ARP_SPOOFING_DETECTED",
            severity="HIGH",
            source_ip="192.168.1.1",
            mac_address="11:22:33:44:55:66, 77:88:99:aa:bb:cc",
            description="Multiple MAC addresses detected for gateway IP",
            timestamp=datetime.now(),
            network_segment="192.168.1.0/24",
            additional_data={"macs": ["11:22:33:44:55:66", "77:88:99:aa:bb:cc"]}
        ),
        SecurityEvent(
            event_type="HOST_MOVEMENT",
            severity="MEDIUM",
            source_ip="192.168.0.50",
            mac_address="dd:ee:ff:11:22:33",
            description="Device moved from 192.168.1.50 to 192.168.0.50",
            timestamp=datetime.now(),
            network_segment="192.168.0.0/24",
            additional_data={"old_ip": "192.168.1.50", "old_network": "192.168.1.0/24"}
        ),
        SecurityEvent(
            event_type="SUSPICIOUS_MAC",
            severity="MEDIUM",
            source_ip="192.168.1.200",
            mac_address="02:00:00:00:00:01",
            description="Locally administered MAC address detected (potentially spoofed)",
            timestamp=datetime.now(),
            network_segment="192.168.1.0/24",
            additional_data={"mac_type": "locally_administered"}
        ),
        SecurityEvent(
            event_type="RAPID_MAC_CHANGE",
            severity="CRITICAL",
            source_ip="192.168.1.1",
            mac_address="various",
            description="Rapid MAC address changes detected for gateway (5 changes in 3 minutes)",
            timestamp=datetime.now(),
            network_segment="192.168.1.0/24",
            additional_data={"change_count": 5}
        )
    ]
    
    for event in test_events:
        security_monitor.log_security_event(event)
        print(f"   📝 Logged {event.severity} event: {event.event_type}")
        time.sleep(0.5)
    
    # Test 2: Get security dashboard data
    print("\n📊 Test 2: Getting security dashboard data...")
    dashboard_data = security_monitor.get_security_dashboard()
    
    print(f"   Total events (24h): {dashboard_data['summary']['total_events_24h']}")
    print(f"   Critical events: {dashboard_data['summary']['critical_events']}")
    print(f"   High events: {dashboard_data['summary']['high_events']}")
    print(f"   Known hosts: {dashboard_data['summary']['known_hosts']}")
    print(f"   Recent events: {len(dashboard_data['recent_events'])}")
    
    # Test 3: Test ARP spoofing detection
    print("\n🕵️  Test 3: Testing ARP spoofing detection...")
    
    # This would normally check the system ARP table
    # For testing, we'll just check the database
    try:
        suspicious_entries = security_monitor.detect_arp_spoofing()
        print(f"   Found {len(suspicious_entries)} suspicious ARP entries")
    except Exception as e:
        print(f"   ARP detection test: {e}")
    
    # Test 4: Test host movement detection
    print("\n🚶 Test 4: Testing host movement detection...")
    
    # Simulate current hosts
    current_hosts = {
        "192.168.1.100": {
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "vendor": "Apple, Inc.",
            "hostname": "test-device"
        },
        "192.168.0.100": {
            "mac_address": "11:22:33:44:55:66", 
            "vendor": "Samsung Electronics",
            "hostname": "samsung-phone"
        }
    }
    
    movements = security_monitor.detect_host_movement(current_hosts)
    print(f"   Detected {len(movements)} host movements")
    
    # Test 5: Test new device detection
    print("\n🆕 Test 5: Testing new device detection...")
    
    new_devices = security_monitor.detect_new_devices(current_hosts)
    print(f"   Detected {len(new_devices)} new devices")
    
    # Test 6: Show recent security events
    print("\n📋 Recent Security Events:")
    print("-" * 50)
    
    for event in dashboard_data['recent_events'][:5]:  # Show last 5
        timestamp = event['timestamp']
        if isinstance(timestamp, str):
            timestamp = timestamp.split('.')[0]  # Remove microseconds
        
        print(f"   [{event['severity']}] {event['event_type']}")
        print(f"   📅 {timestamp}")
        print(f"   📍 {event['source_ip']} ({event['network_segment']})")
        print(f"   💬 {event['description']}")
        print()
    
    print("✅ Security monitor testing completed!")
    print("\n🌐 Start the web server to see the security dashboard:")
    print("   python app.py")
    print("   Then visit: http://localhost:8080/security")

if __name__ == "__main__":
    test_security_monitor()
