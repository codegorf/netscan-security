#!/usr/bin/env python3
"""
Network Scanner Tool
A comprehensive network discovery and analysis tool for macOS

Features:
- Network host discovery
- Port scanning
- OS detection
- Service identification
- Web-based dashboard
- SQLite database storage
- Notes and annotations

Usage:
    python main.py                  # Start web interface
    python main.py --scan           # Run command-line scan
    python main.py --help           # Show help
"""

import argparse
import sys
import os
from database import DatabaseManager
from scanner import NetworkScanner
from app import app

def command_line_scan(networks, deep_scan=False):
    """Run a command-line network scan"""
    print("🔍 Starting Network Scanner...")
    print("=" * 50)
    
    # Initialize components
    db_manager = DatabaseManager()
    scanner = NetworkScanner(db_manager)
    
    def progress_callback(current, total, ip):
        progress = (current / total) * 100 if total > 0 else 0
        print(f"\r🔄 Scanning: {ip} ({current}/{total} - {progress:.1f}%)", end="", flush=True)
    
    try:
        # Start scan
        print(f"🎯 Target networks: {', '.join(networks)}")
        print(f"🔧 Deep scan: {'Enabled' if deep_scan else 'Disabled'}")
        print()
        
        discovered_hosts = scanner.scan_multiple_networks(networks, deep_scan, progress_callback)
        
        print("\n" + "=" * 50)
        print(f"✅ Scan completed! Found {len(discovered_hosts)} hosts")
        print("=" * 50)
        
        # Display results
        if discovered_hosts:
            print("\n📋 Discovered Hosts:")
            print("-" * 80)
            print(f"{'IP Address':<15} {'Hostname':<20} {'MAC Address':<18} {'Vendor':<15} {'Status'}")
            print("-" * 80)
            
            for host in discovered_hosts:
                status = "🟢 Online" if host.get('is_pingable') else "🔴 Offline"
                print(f"{host['ip_address']:<15} "
                      f"{(host.get('hostname') or 'Unknown'):<20} "
                      f"{(host.get('mac_address') or 'N/A'):<18} "
                      f"{(host.get('vendor') or 'Unknown'):<15} "
                      f"{status}")
        
        print(f"\n💾 Results saved to database: network_scan.db")
        print(f"🌐 Start web interface with: python main.py --web")
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error during scan: {e}")
        sys.exit(1)

def start_web_interface():
    """Start the Flask web interface"""
    print("🌐 Starting Network Scanner Web Interface...")
    print("=" * 50)
    print("📊 Dashboard: http://localhost:8080")
    print("🔍 To scan networks: http://localhost:8080/scan")
    print("💻 Hosts overview: http://localhost:8080/hosts")
    print("=" * 50)
    print("Press Ctrl+C to stop the server")
    print()
    
    try:
        app.run(debug=False, host='0.0.0.0', port=8080)
    except KeyboardInterrupt:
        print("\n\n👋 Server stopped")

def setup_database():
    """Initialize the database"""
    print("🗄️  Setting up database...")
    db_manager = DatabaseManager()
    print("✅ Database initialized: network_scan.db")

def show_stats():
    """Show database statistics"""
    db_manager = DatabaseManager()
    hosts = db_manager.get_all_hosts()
    
    print("📊 Network Scanner Statistics")
    print("=" * 30)
    print(f"Total hosts discovered: {len(hosts)}")
    print(f"Active hosts: {len([h for h in hosts if h['is_active']])}")
    print(f"Pingable hosts: {len([h for h in hosts if h['is_pingable']])}")
    print(f"Hosts with open ports: {len([h for h in hosts if h['port_count'] > 0])}")
    
    # Vendor breakdown
    vendors = {}
    for host in hosts:
        vendor = host.get('vendor', 'Unknown')
        vendors[vendor] = vendors.get(vendor, 0) + 1
    
    if vendors:
        print("\n🏢 Vendor breakdown:")
        for vendor, count in sorted(vendors.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"  {vendor}: {count}")

def refresh_vendor_database():
    """Download and refresh the vendor database"""
    print("🔄 Refreshing vendor database...")
    print("=" * 40)
    
    # Remove existing vendor file to force download
    import os
    vendor_file = "oui_vendors.txt"
    if os.path.exists(vendor_file):
        os.remove(vendor_file)
        print("🗑️  Removed old vendor database")
    
    # Initialize scanner to trigger vendor database download
    db_manager = DatabaseManager()
    scanner = NetworkScanner(db_manager)
    
    print("✅ Vendor database refresh complete!")
    print(f"📁 Vendor database saved to: {vendor_file}")

def main():
    parser = argparse.ArgumentParser(
        description="Network Scanner Tool - Comprehensive network discovery for macOS",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                                    # Start web interface
  python main.py --scan                            # Quick scan default networks  
  python main.py --scan --deep                     # Deep scan with port discovery
  python main.py --scan --networks 192.168.1.0/24 # Scan specific network
  python main.py --stats                           # Show database statistics
  python main.py --setup                           # Initialize database

Default networks: 192.168.0.1-255, 192.168.1.1-255
        """
    )
    
    parser.add_argument(
        '--scan', '-s',
        action='store_true',
        help='Run command-line network scan'
    )
    
    parser.add_argument(
        '--web', '-w',
        action='store_true',
        help='Start web interface (default action)'
    )
    
    parser.add_argument(
        '--networks', '-n',
        nargs='+',
        default=['192.168.0.1-255', '192.168.1.1-255'],
        help='Network ranges to scan (default: 192.168.0.1-255 192.168.1.1-255)'
    )
    
    parser.add_argument(
        '--deep', '-d',
        action='store_true',
        help='Enable deep scanning (port scanning, OS detection)'
    )
    
    parser.add_argument(
        '--setup',
        action='store_true',
        help='Initialize database and exit'
    )
    
    parser.add_argument(
        '--stats',
        action='store_true',
        help='Show database statistics and exit'
    )
    
    parser.add_argument(
        '--refresh-vendors',
        action='store_true',
        help='Download latest vendor database and exit'
    )
    
    args = parser.parse_args()
    
    # Handle specific actions
    if args.setup:
        setup_database()
        return
    
    if args.stats:
        show_stats()
        return
    
    if args.refresh_vendors:
        refresh_vendor_database()
        return
    
    if args.scan:
        command_line_scan(args.networks, args.deep)
        return
    
    # Default action: start web interface
    start_web_interface()

if __name__ == "__main__":
    main()
