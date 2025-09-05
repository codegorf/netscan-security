#!/usr/bin/env python3
"""
Real Network Security Demo
Demonstrates security monitoring with your actual network devices
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager
from security_monitor import NetworkSecurityMonitor, SecurityEvent
from datetime import datetime
import time

def demo_real_security_scenarios():
    """Demo realistic security scenarios using your actual network"""
    print("🛡️  REAL NETWORK SECURITY DEMONSTRATION")
    print("=" * 50)
    
    db_manager = DatabaseManager()
    security_monitor = NetworkSecurityMonitor(db_manager)
    
    # Get real network hosts
    hosts = db_manager.get_all_hosts()
    real_devices = []
    
    # Find some real devices to use in scenarios
    for host in hosts:
        if host.get('mac_address') and host['mac_address'] != '00:00:00:00:00:00':
            real_devices.append(host)
    
    print(f"📊 Using {len(real_devices)} real devices for security demonstration")
    
    # Scenario 1: Gateway/Router monitoring (common target for attacks)
    print(f"\n🔍 Scenario 1: Critical Infrastructure Monitoring")
    print("-" * 40)
    
    gateway_candidates = [h for h in real_devices if h['ip_address'] in ['192.168.0.1', '192.168.1.1']]
    if gateway_candidates:
        gateway = gateway_candidates[0]
        print(f"   🌐 Monitoring gateway: {gateway['ip_address']} ({gateway['mac_address']})")
        
        # Simulate potential ARP spoofing on gateway
        event = SecurityEvent(
            event_type="CRITICAL_INFRASTRUCTURE_ALERT",
            severity="HIGH",
            source_ip=gateway['ip_address'],
            mac_address=gateway['mac_address'],
            description=f"Gateway device {gateway['ip_address']} under enhanced monitoring",
            timestamp=datetime.now(),
            network_segment=security_monitor._get_network_segment(gateway['ip_address']),
            additional_data={
                'device_type': 'gateway',
                'vendor': gateway.get('vendor', 'Unknown'),
                'importance': 'critical'
            }
        )
        security_monitor.log_security_event(event)
        print(f"   ✅ Gateway monitoring alert logged")
    
    # Scenario 2: Unknown device analysis
    print(f"\n🔍 Scenario 2: Unknown Device Analysis")
    print("-" * 40)
    
    unknown_devices = [h for h in real_devices if h.get('vendor') in ['Unknown', 'Unknown Vendor']]
    if unknown_devices:
        device = unknown_devices[0]
        print(f"   ❓ Analyzing unknown device: {device['ip_address']} ({device['mac_address']})")
        
        # Check if MAC suggests it might be suspicious
        mac = device['mac_address'].lower()
        suspicious_reasons = []
        
        # Check for locally administered MAC
        if len(mac) >= 2 and mac[1] in ['2', '6', 'a', 'e']:
            suspicious_reasons.append("locally administered MAC")
        
        # Check for sequential patterns
        if '00:00:00' in mac or '11:11:11' in mac:
            suspicious_reasons.append("patterned MAC")
        
        if suspicious_reasons:
            event = SecurityEvent(
                event_type="SUSPICIOUS_UNKNOWN_DEVICE",
                severity="MEDIUM",
                source_ip=device['ip_address'],
                mac_address=device['mac_address'],
                description=f"Unknown device with suspicious characteristics: {', '.join(suspicious_reasons)}",
                timestamp=datetime.now(),
                network_segment=security_monitor._get_network_segment(device['ip_address']),
                additional_data={
                    'suspicious_reasons': suspicious_reasons,
                    'recommendation': 'investigate device identity'
                }
            )
            security_monitor.log_security_event(event)
            print(f"   ⚠️  Suspicious device alert logged: {suspicious_reasons}")
        else:
            print(f"   ✅ Device appears normal (no suspicious patterns)")
    
    # Scenario 3: Vendor-based device tracking
    print(f"\n🔍 Scenario 3: Device Vendor Analysis")
    print("-" * 40)
    
    vendor_devices = {}
    for device in real_devices:
        vendor = device.get('vendor', 'Unknown')
        if vendor not in vendor_devices:
            vendor_devices[vendor] = []
        vendor_devices[vendor].append(device)
    
    # Check for interesting vendors
    interesting_vendors = ['Apple, Inc.', 'Raspberry Pi Foundation', 'Intel Corporate']
    
    for vendor in interesting_vendors:
        if vendor in vendor_devices:
            devices = vendor_devices[vendor]
            print(f"   🏢 {vendor}: {len(devices)} devices")
            
            for device in devices:
                event = SecurityEvent(
                    event_type="VENDOR_DEVICE_INVENTORY",
                    severity="LOW",
                    source_ip=device['ip_address'],
                    mac_address=device['mac_address'],
                    description=f"{vendor} device tracked in network inventory",
                    timestamp=datetime.now(),
                    network_segment=security_monitor._get_network_segment(device['ip_address']),
                    additional_data={
                        'vendor': vendor,
                        'device_count': len(devices),
                        'tracking_reason': 'vendor_inventory'
                    }
                )
                security_monitor.log_security_event(event)
    
    # Scenario 4: Network segment analysis
    print(f"\n🔍 Scenario 4: Network Segmentation Security")
    print("-" * 40)
    
    segment_counts = {'192.168.0.x': 0, '192.168.1.x': 0}
    
    for device in real_devices:
        ip = device['ip_address']
        if ip.startswith('192.168.0.'):
            segment_counts['192.168.0.x'] += 1
        elif ip.startswith('192.168.1.'):
            segment_counts['192.168.1.x'] += 1
    
    for segment, count in segment_counts.items():
        if count > 0:
            print(f"   📊 {segment}: {count} devices")
            
            # Create segment summary event
            event = SecurityEvent(
                event_type="NETWORK_SEGMENT_SUMMARY",
                severity="LOW",
                source_ip=segment,
                mac_address="segment",
                description=f"Network segment {segment} contains {count} monitored devices",
                timestamp=datetime.now(),
                network_segment=segment,
                additional_data={
                    'device_count': count,
                    'segment': segment,
                    'security_zone': 'internal'
                }
            )
            security_monitor.log_security_event(event)
    
    # Scenario 5: Device with most open ports (potential security risk)
    print(f"\n🔍 Scenario 5: High-Risk Device Analysis")
    print("-" * 40)
    
    # Find device with most ports from your database
    high_risk_device = None
    max_ports = 0
    
    for device in real_devices:
        port_count = device.get('port_count', 0)
        if port_count > max_ports:
            max_ports = port_count
            high_risk_device = device
    
    if high_risk_device and max_ports > 0:
        print(f"   ⚠️  High-risk device: {high_risk_device['ip_address']} ({max_ports} open ports)")
        
        event = SecurityEvent(
            event_type="HIGH_RISK_DEVICE_DETECTED",
            severity="MEDIUM",
            source_ip=high_risk_device['ip_address'],
            mac_address=high_risk_device['mac_address'],
            description=f"Device has {max_ports} open ports - elevated security risk",
            timestamp=datetime.now(),
            network_segment=security_monitor._get_network_segment(high_risk_device['ip_address']),
            additional_data={
                'open_ports': max_ports,
                'vendor': high_risk_device.get('vendor', 'Unknown'),
                'risk_level': 'elevated',
                'recommendation': 'review port configuration'
            }
        )
        security_monitor.log_security_event(event)
        print(f"   ✅ High-risk device alert logged")
    else:
        print(f"   ✅ No high-risk devices identified")
    
    print(f"\n📊 Security Demo Summary:")
    print(f"   - Total monitored devices: {len(real_devices)}")
    print(f"   - Network segments: {len(segment_counts)}")
    print(f"   - Vendor categories: {len(vendor_devices)}")
    print(f"   - Security events generated: Multiple realistic scenarios")
    
    print(f"\n🌐 View all security events at: http://localhost:8080/security")
    print(f"✅ Real network security demonstration complete!")

if __name__ == "__main__":
    demo_real_security_scenarios()
