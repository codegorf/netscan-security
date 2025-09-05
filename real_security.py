#!/usr/bin/env python3
"""
Real Network Security Monitor
Uses actual network data from your current database and live ARP monitoring
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager
from security_monitor import NetworkSecurityMonitor, SecurityEvent
from datetime import datetime, timedelta
import subprocess
import re
import time

def get_live_arp_data():
    """Get live ARP data from system"""
    arp_entries = []
    
    try:
        # Get ARP table with shorter timeout
        result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=5)
        
        if result.returncode == 0:
            print(f"📡 ARP Table Entries Found: {len(result.stdout.strip().split(chr(10)))}")
            
            for line in result.stdout.strip().split('\n'):
                if line.strip():
                    # Parse: ? (ip) at mac on interface [type]
                    match = re.search(r'\(([0-9.]+)\) at ([0-9a-f:]+)', line, re.IGNORECASE)
                    if match:
                        ip, mac = match.groups()
                        interface_match = re.search(r'on (\w+)', line)
                        interface = interface_match.group(1) if interface_match else 'unknown'
                        
                        arp_entries.append({
                            'ip': ip,
                            'mac': mac.lower(),
                            'interface': interface,
                            'timestamp': datetime.now(),
                            'raw_line': line.strip()
                        })
            
            print(f"✅ Parsed {len(arp_entries)} valid ARP entries")
            
            # Show sample entries
            for entry in arp_entries[:5]:
                print(f"   📍 {entry['ip']:<15} → {entry['mac']:<17} ({entry['interface']})")
                
        else:
            print(f"❌ ARP command failed: {result.stderr}")
            
    except subprocess.TimeoutExpired:
        print("⏰ ARP command timed out")
    except Exception as e:
        print(f"❌ Error getting ARP data: {e}")
    
    return arp_entries

def analyze_real_network_security():
    """Analyze security of your actual network"""
    print("🔍 REAL NETWORK SECURITY ANALYSIS")
    print("=" * 50)
    
    # Initialize database
    db_manager = DatabaseManager()
    
    # Get your actual hosts from database
    print("📊 Loading your network hosts...")
    hosts = db_manager.get_all_hosts()
    print(f"   Found {len(hosts)} hosts in database")
    
    # Get live ARP data
    print("\n📡 Getting live ARP table...")
    live_arp = get_live_arp_data()
    
    if not live_arp:
        print("⚠️  No ARP data available - security monitoring limited")
        return
    
    # Analysis 1: Compare database hosts vs live ARP
    print("\n🔍 Analysis 1: Database vs Live Network")
    print("-" * 40)
    
    db_ips = {host['ip_address'] for host in hosts}
    arp_ips = {entry['ip'] for entry in live_arp}
    
    # Hosts in database but not in ARP (offline?)
    offline_hosts = db_ips - arp_ips
    print(f"📴 Hosts in DB but not in ARP: {len(offline_hosts)}")
    if offline_hosts:
        for ip in sorted(list(offline_hosts)[:5]):
            host = next(h for h in hosts if h['ip_address'] == ip)
            vendor = host.get('vendor', 'Unknown')
            print(f"   📍 {ip:<15} {vendor}")
    
    # Hosts in ARP but not in database (new devices?)
    new_devices = arp_ips - db_ips
    print(f"\n🆕 New devices in ARP: {len(new_devices)}")
    if new_devices:
        for entry in live_arp:
            if entry['ip'] in new_devices:
                print(f"   📍 {entry['ip']:<15} {entry['mac']:<17} (NEW)")
    
    # Analysis 2: MAC address consistency check
    print(f"\n🔍 Analysis 2: MAC Address Consistency")
    print("-" * 40)
    
    mac_changes = 0
    for entry in live_arp:
        ip = entry['ip']
        live_mac = entry['mac']
        
        # Find this IP in database
        db_host = next((h for h in hosts if h['ip_address'] == ip), None)
        if db_host and db_host.get('mac_address'):
            db_mac = db_host['mac_address'].lower()
            if db_mac != live_mac and db_mac != '00:00:00:00:00:00':
                mac_changes += 1
                vendor = db_host.get('vendor', 'Unknown')
                print(f"   ⚠️  {ip:<15} MAC changed: {db_mac} → {live_mac} ({vendor})")
    
    print(f"📊 MAC address changes detected: {mac_changes}")
    
    # Analysis 3: Check for duplicate IPs (ARP spoofing)
    print(f"\n🔍 Analysis 3: ARP Spoofing Detection")
    print("-" * 40)
    
    ip_mac_map = {}
    for entry in live_arp:
        ip = entry['ip']
        mac = entry['mac']
        
        if ip in ip_mac_map:
            if ip_mac_map[ip] != mac:
                print(f"   🚨 POTENTIAL ARP SPOOFING: {ip}")
                print(f"      Multiple MACs: {ip_mac_map[ip]} vs {mac}")
        else:
            ip_mac_map[ip] = mac
    
    # Analysis 4: Suspicious MAC patterns
    print(f"\n🔍 Analysis 4: Suspicious MAC Patterns")
    print("-" * 40)
    
    suspicious_macs = 0
    for entry in live_arp:
        mac = entry['mac']
        ip = entry['ip']
        
        # Check for locally administered MAC (2nd bit set)
        if len(mac) >= 2:
            second_char = mac[1].upper()
            if second_char in ['2', '6', 'A', 'E']:
                suspicious_macs += 1
                print(f"   ⚠️  {ip:<15} {mac:<17} (Locally administered)")
        
        # Check for common VM/virtual MACs
        vm_prefixes = ['08:00:27', '52:54:00', '00:50:56', '00:0c:29']
        for prefix in vm_prefixes:
            if mac.startswith(prefix):
                print(f"   🖥️  {ip:<15} {mac:<17} (Virtual machine)")
                break
    
    print(f"📊 Suspicious MAC addresses: {suspicious_macs}")
    
    # Analysis 5: Network segments analysis
    print(f"\n🔍 Analysis 5: Network Segmentation")
    print("-" * 40)
    
    segments = {}
    for entry in live_arp:
        ip = entry['ip']
        if ip.startswith('192.168.0.'):
            segment = '192.168.0.x'
        elif ip.startswith('192.168.1.'):
            segment = '192.168.1.x'
        elif ip.startswith('169.254.'):
            segment = 'Link-local'
        else:
            segment = 'Other'
        
        segments[segment] = segments.get(segment, 0) + 1
    
    for segment, count in segments.items():
        print(f"   📊 {segment:<15} {count} devices")
    
    print(f"\n✅ Real network security analysis complete!")
    print(f"📈 Summary:")
    print(f"   - Database hosts: {len(hosts)}")
    print(f"   - Live ARP entries: {len(live_arp)}")
    print(f"   - New devices: {len(new_devices)}")
    print(f"   - MAC changes: {mac_changes}")
    print(f"   - Suspicious MACs: {suspicious_macs}")
    
    return {
        'total_hosts': len(hosts),
        'live_arp_entries': len(live_arp),
        'new_devices': len(new_devices),
        'mac_changes': mac_changes,
        'suspicious_macs': suspicious_macs,
        'live_arp': live_arp
    }

def start_real_monitoring():
    """Start monitoring with real network data"""
    print("\n🛡️  STARTING REAL NETWORK MONITORING")
    print("=" * 50)
    
    db_manager = DatabaseManager()
    security_monitor = NetworkSecurityMonitor(db_manager)
    
    # Get current hosts from database (your real network)
    hosts = db_manager.get_all_hosts()
    current_hosts = {}
    for host in hosts:
        current_hosts[host['ip_address']] = host
    
    print(f"📊 Loaded {len(current_hosts)} hosts from database")
    
    # Update known hosts in security monitor
    security_monitor.known_hosts = {}
    for ip, host in current_hosts.items():
        security_monitor.known_hosts[ip] = {
            'mac_address': host.get('mac_address', ''),
            'last_seen': datetime.now(),
            'network': security_monitor._get_network_segment(ip),
            'vendor': host.get('vendor', 'Unknown'),
            'hostname': host.get('hostname', 'Unknown')
        }
    
    print(f"✅ Security monitor initialized with real data")
    
    # Perform real security checks
    print("\n🔍 Running security analysis...")
    
    # Check for new devices (using live ARP vs database)
    live_arp = get_live_arp_data()
    if live_arp:
        # Create temporary hosts dict from ARP
        arp_hosts = {}
        for entry in live_arp:
            arp_hosts[entry['ip']] = {
                'mac_address': entry['mac'],
                'vendor': 'Unknown',  # Would need lookup
                'hostname': 'Unknown'
            }
        
        # Detect new devices
        new_devices = security_monitor.detect_new_devices(arp_hosts)
        print(f"   🆕 New devices detected: {len(new_devices)}")
        
        # Detect host movements
        movements = security_monitor.detect_host_movement(arp_hosts)
        print(f"   🚶 Host movements detected: {len(movements)}")
        
        # Manual ARP spoofing check (since live ARP works)
        ip_mac_map = {}
        for entry in live_arp:
            ip = entry['ip']
            mac = entry['mac']
            if ip in ip_mac_map and ip_mac_map[ip] != mac:
                # ARP spoofing detected!
                event = SecurityEvent(
                    event_type="ARP_SPOOFING_DETECTED",
                    severity="CRITICAL",
                    source_ip=ip,
                    mac_address=f"{ip_mac_map[ip]}, {mac}",
                    description=f"REAL ARP SPOOFING: Multiple MAC addresses for {ip}",
                    timestamp=datetime.now(),
                    network_segment=security_monitor._get_network_segment(ip),
                    additional_data={'macs': [ip_mac_map[ip], mac]}
                )
                security_monitor.log_security_event(event)
                print(f"   🚨 REAL ARP SPOOFING DETECTED: {ip}")
            else:
                ip_mac_map[ip] = mac
    
    print("\n✅ Real-time security monitoring active!")
    print("🌐 View results at: http://localhost:8080/security")

if __name__ == "__main__":
    # Run real network analysis
    analysis = analyze_real_network_security()
    
    # Start real monitoring
    start_real_monitoring()
