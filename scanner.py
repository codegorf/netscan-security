import socket
import subprocess
import threading
import time
import ipaddress
import re
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import netifaces
import requests
from getmac import get_mac_address
from ping3 import ping
import dns.resolver
import dns.reversename

try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

try:
    from scapy.all import ARP, Ether, srp, IPv6, ICMPv6ND_NS
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

class NetworkScanner:
    def __init__(self, db_manager):
        self.db_manager = db_manager
        self.vendor_db = {}
        self.load_vendor_database()
        
    def load_vendor_database(self):
        """Load MAC vendor database from IEEE OUI registry"""
        import os
        import requests
        import re
        
        vendor_file = "oui_vendors.txt"
        
        try:
            # Try to load existing vendor database
            if os.path.exists(vendor_file):
                print("📂 Loading existing vendor database...")
                self.load_vendor_file(vendor_file)
            else:
                print("🌐 Downloading IEEE OUI vendor database...")
                self.download_vendor_database(vendor_file)
                
        except Exception as e:
            print(f"Warning: Could not load vendor database: {e}")
            # Fallback to basic vendor database
            self.vendor_db = {
                "00:50:56": "VMware",
                "08:00:27": "Oracle VirtualBox", 
                "52:54:00": "QEMU/KVM",
                "00:0c:29": "VMware",
                "00:1c:42": "Parallels",
                "b8:27:eb": "Raspberry Pi Foundation",
                "dc:a6:32": "Raspberry Pi Foundation",
                "e4:5f:01": "Raspberry Pi Foundation",
                "28:cd:c1": "Apple",
                "a4:83:e7": "Apple", 
                "ac:de:48": "Apple",
                "10:dd:b1": "Apple",
                "98:01:a7": "Apple",
                "00:21:9b": "Dell",
                "24:9a:d8": "Unknown Vendor",
                "1c:61:b4": "Unknown Vendor",
                "ac:b4:80": "Unknown Vendor",
                "f0:09:0d": "Unknown Vendor",
                "14:2d:27": "Unknown Vendor",
                "00:1e:c9": "Asix Electronics",
                "a4:ba:db": "Unknown Vendor"
            }
    
    def download_vendor_database(self, vendor_file):
        """Download and parse IEEE OUI database"""
        try:
            url = "https://standards-oui.ieee.org/oui/oui.txt"
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            
            # Parse the OUI file
            self.vendor_db = {}
            lines = response.text.split('\n')
            
            for line in lines:
                if '(hex)' in line:
                    parts = line.split('\t')
                    if len(parts) >= 3:
                        # Clean the OUI - remove (hex) and format properly
                        oui_raw = parts[0].strip().replace('   (hex)', '')
                        oui = oui_raw.replace('-', ':')
                        vendor = parts[2].strip()
                        self.vendor_db[oui] = vendor
            
            # Save to local file for future use
            with open(vendor_file, 'w', encoding='utf-8') as f:
                for oui, vendor in self.vendor_db.items():
                    f.write(f"{oui}\t{vendor}\n")
            
            print(f"✅ Downloaded {len(self.vendor_db)} vendor entries")
            
        except Exception as e:
            print(f"Warning: Could not download vendor database: {e}")
            raise
    
    def load_vendor_file(self, vendor_file):
        """Load vendor database from local file"""
        self.vendor_db = {}
        try:
            with open(vendor_file, 'r', encoding='utf-8') as f:
                for line in f:
                    parts = line.strip().split('\t')
                    if len(parts) >= 2:
                        oui = parts[0]
                        vendor = parts[1]
                        self.vendor_db[oui] = vendor
            
            print(f"✅ Loaded {len(self.vendor_db)} vendor entries from cache")
            
        except Exception as e:
            print(f"Warning: Could not load vendor file: {e}")
            raise
    
    def get_arp_table_hosts(self):
        """Get hosts from local ARP table - these are likely to be active"""
        active_ips = set()
        try:
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    # Parse ARP entries like: hostname (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on en0
                    import re
                    ip_match = re.search(r'\((\d+\.\d+\.\d+\.\d+)\)', line)
                    if ip_match:
                        ip = ip_match.group(1)
                        # Only include local network IPs
                        if ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('172.'):
                            active_ips.add(ip)
        except subprocess.TimeoutExpired:
            print("Warning: ARP command timed out - will scan random IPs instead")
        except Exception as e:
            print(f"Warning: Could not read ARP table: {e}")
        
        print(f"📋 Found {len(active_ips)} hosts in ARP table: {sorted(list(active_ips))}")
        return active_ips
    
    def get_vendor_from_mac(self, mac_address):
        """Get vendor information from MAC address"""
        if not mac_address:
            return "Unknown"
        
        # Clean and normalize MAC address
        mac_clean = mac_address.replace('-', ':').replace('.', ':').upper()
        
        # Get first 3 octets (OUI) - first 8 characters including colons
        if len(mac_clean) >= 8:
            oui = mac_clean[:8]
            vendor = self.vendor_db.get(oui, None)
            
            if vendor:
                return vendor
            
            # Try without colons (6 characters)
            oui_no_colons = mac_clean.replace(':', '')[:6]
            if len(oui_no_colons) == 6:
                # Format as XX:XX:XX
                oui_formatted = f"{oui_no_colons[:2]}:{oui_no_colons[2:4]}:{oui_no_colons[4:6]}"
                vendor = self.vendor_db.get(oui_formatted, None)
                if vendor:
                    return vendor
        
        return "Unknown"
    
    def ping_host(self, ip):
        """Ultra-conservative ping test - must pass multiple checks"""
        # Test 1: ping3 library
        try:
            result = ping(ip, timeout=2)
            if result is None or result <= 0:
                return False
        except Exception:
            return False
        
        # Test 2: System ping with strict validation
        try:
            result = subprocess.run(
                ['ping', '-c', '1', '-W', '2000', ip],
                capture_output=True,
                text=True,
                timeout=5
            )
            # Must have return code 0 AND contain timing info
            if result.returncode != 0 or 'time=' not in result.stdout:
                return False
        except Exception:
            return False
        
        # Test 3: Second ping to confirm consistency
        try:
            result2 = ping(ip, timeout=1)
            if result2 is None or result2 <= 0:
                return False
        except Exception:
            return False
        
        return True
    
    def get_hostname(self, ip):
        """Get hostname for an IP address"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except Exception:
            return None
    
    def get_dns_name(self, ip):
        """Get DNS name using reverse DNS lookup"""
        try:
            addr = dns.reversename.from_address(ip)
            hostname = str(dns.resolver.resolve(addr, "PTR")[0])
            return hostname.rstrip('.')
        except Exception:
            return None
    
    def get_mac_address_for_ip(self, ip):
        """Get MAC address for an IP using ARP"""
        try:
            mac = get_mac_address(ip=ip)
            return mac
        except Exception:
            pass
        
        # Fallback to ARP table
        try:
            result = subprocess.run(
                ['arp', '-n', ip],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    if ip in line and 'incomplete' not in line:
                        parts = line.split()
                        for part in parts:
                            if ':' in part and len(part) == 17:
                                return part.lower()
        except Exception:
            pass
        
        return None
    
    def get_ipv6_address(self, ip):
        """Attempt to discover IPv6 address for a host"""
        try:
            # Try to get IPv6 address from neighbor discovery
            result = subprocess.run(
                ['ping6', '-c', '1', f'ff02::1%en0'],
                capture_output=True,
                text=True,
                timeout=3
            )
            
            # This is a simplified approach - in practice, IPv6 discovery is more complex
            return None
        except Exception:
            return None
    
    def get_smb_info(self, ip):
        """Get SMB information from a host"""
        smb_name = None
        smb_domain = None
        
        try:
            # Try nbtscan if available
            result = subprocess.run(
                ['nbtscan', '-r', ip],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            smb_name = parts[1]
                        if len(parts) >= 3:
                            smb_domain = parts[2]
        except Exception:
            pass
        
        # Fallback to smbclient
        try:
            result = subprocess.run(
                ['smbclient', '-L', ip, '-N'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                # Parse smbclient output for hostname
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Domain=' in line:
                        domain_match = re.search(r'Domain=\[([^\]]+)\]', line)
                        if domain_match:
                            smb_domain = domain_match.group(1)
                    if 'OS=' in line:
                        # Extract computer name if available
                        pass
        except Exception:
            pass
        
        return smb_name, smb_domain
    
    def get_mdns_name(self, ip):
        """Get mDNS name for a host"""
        try:
            # Try to resolve .local domain
            result = subprocess.run(
                ['dns-sd', '-G', 'v4', ip],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    if '.local.' in line:
                        parts = line.split()
                        for part in parts:
                            if '.local.' in part:
                                return part
        except Exception:
            pass
        
        return None
    
    def scan_host_ports(self, ip, port_range="1-1000"):
        """Scan ports on a specific host"""
        open_ports = []
        
        if NMAP_AVAILABLE:
            try:
                nm = nmap.PortScanner()
                result = nm.scan(ip, port_range, '-sS -sV --version-intensity 3')
                
                if ip in result['scan']:
                    host_info = result['scan'][ip]
                    if 'tcp' in host_info:
                        for port, info in host_info['tcp'].items():
                            if info['state'] == 'open':
                                port_info = {
                                    'port_number': port,
                                    'protocol': 'tcp',
                                    'state': info['state'],
                                    'service': info.get('name', ''),
                                    'version': info.get('version', ''),
                                    'banner': f"{info.get('product', '')} {info.get('version', '')}".strip()
                                }
                                open_ports.append(port_info)
                
                return open_ports
            except Exception as e:
                print(f"Nmap scan failed for {ip}: {e}")
        
        # Fallback to basic socket scanning
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 8443, 3389, 5900]
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    # Try to get service name
                    try:
                        service = socket.getservbyport(port)
                    except:
                        service = "unknown"
                    
                    return {
                        'port_number': port,
                        'protocol': 'tcp',
                        'state': 'open',
                        'service': service,
                        'version': '',
                        'banner': ''
                    }
            except Exception:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(scan_port, port) for port in common_ports]
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)
        
        return open_ports
    
    def detect_os(self, ip):
        """Attempt to detect operating system"""
        if NMAP_AVAILABLE:
            try:
                nm = nmap.PortScanner()
                result = nm.scan(ip, arguments='-O')
                
                if ip in result['scan']:
                    host_info = result['scan'][ip]
                    if 'osmatch' in host_info:
                        os_matches = host_info['osmatch']
                        if os_matches:
                            return os_matches[0]['name']
            except Exception:
                pass
        
        # Basic OS detection based on ping TTL
        try:
            result = subprocess.run(
                ['ping', '-c', '1', ip],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                ttl_match = re.search(r'ttl=(\d+)', result.stdout)
                if ttl_match:
                    ttl = int(ttl_match.group(1))
                    if ttl <= 64:
                        return "Linux/Unix"
                    elif ttl <= 128:
                        return "Windows"
                    else:
                        return "Network Device"
        except Exception:
            pass
        
        return "Unknown"
    
    def scan_network_range(self, network_range, deep_scan=False, progress_callback=None):
        """Scan a network range for active hosts"""
        print(f"🔍 Starting scan of {network_range}")
        
        # First, get known active hosts from ARP table
        arp_hosts = self.get_arp_table_hosts()
        print(f"📋 Found {len(arp_hosts)} hosts in ARP table: {list(arp_hosts)}")
        
        try:
            network = ipaddress.IPv4Network(network_range, strict=False)
        except ValueError:
            # Handle individual IP or range like 192.168.1.1-255
            if '-' in network_range:
                base_ip, end_range = network_range.rsplit('-', 1)
                base_parts = base_ip.split('.')
                start_ip = int(base_parts[-1])
                end_ip = int(end_range)
                
                hosts = []
                for i in range(start_ip, end_ip + 1):
                    ip_parts = base_parts[:-1] + [str(i)]
                    hosts.append('.'.join(ip_parts))
            else:
                hosts = [network_range]
        else:
            hosts = [str(ip) for ip in network]
        
        # Prioritize ARP table hosts + add some random sampling for discovery
        priority_hosts = []
        random_hosts = []
        
        for ip in hosts:
            if ip in arp_hosts:
                priority_hosts.append(ip)
            else:
                random_hosts.append(ip)
        
        # Scan ARP hosts first, then sample some random ones
        import random
        sample_size = min(50, len(random_hosts))  # Limit random scanning to 50 hosts
        if random_hosts:
            random_sample = random.sample(random_hosts, sample_size)
        else:
            random_sample = []
        
        scan_targets = priority_hosts + random_sample
        total_hosts = len(scan_targets)
        
        print(f"🎯 Scanning {len(priority_hosts)} ARP hosts + {len(random_sample)} random hosts")
        
        discovered_hosts = []
        
        def scan_single_host(ip, index):
            if progress_callback:
                progress_callback(index, total_hosts, ip)
            
            # Skip network and broadcast addresses
            if ip.endswith('.0') or ip.endswith('.255'):
                return None
            
            # For ARP hosts, we know they're likely active, so try ping with shorter timeout
            # For random hosts, use normal timeout
            is_arp_host = ip in arp_hosts
            
            if is_arp_host:
                print(f"🔗 Scanning ARP host {ip}...")
                ping_success = self.ping_host(ip)
            else:
                print(f"🔍 Testing random host {ip}...")
                ping_success = self.ping_host(ip)
            
            if not ping_success:
                return None
            
            print(f"✅ Host {ip} is responding - gathering information...")
            
            host_data = {
                'ip_address': ip,
                'is_pingable': True,
                'hostname': self.get_hostname(ip),
                'dns_name': self.get_dns_name(ip),
                'mac_address': self.get_mac_address_for_ip(ip),
                'ipv6_address': self.get_ipv6_address(ip),
                'mdns_name': self.get_mdns_name(ip),
                'os_detection': self.detect_os(ip)
            }
            
            # Get vendor info from MAC
            if host_data['mac_address']:
                host_data['vendor'] = self.get_vendor_from_mac(host_data['mac_address'])
            
            # Get SMB info
            smb_name, smb_domain = self.get_smb_info(ip)
            host_data['smb_name'] = smb_name
            host_data['smb_domain'] = smb_domain
            
            # Save to database
            host_id = self.db_manager.add_or_update_host(host_data)
            
            # Port scanning if requested
            if deep_scan:
                print(f"🔌 Port scanning {ip}...")
                ports = self.scan_host_ports(ip)
                for port_info in ports:
                    self.db_manager.add_port_info(host_id, port_info)
            
            discovered_hosts.append(host_data)
            return host_data
        
        # Scan hosts in parallel with reduced thread count for more conservative approach
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(scan_single_host, ip, i) for i, ip in enumerate(scan_targets)]
            
            for future in as_completed(futures):
                try:
                    result = future.result()
                    if result:
                        print(f"📍 Found active host: {result['ip_address']} ({result.get('hostname', 'Unknown')})")
                except Exception as e:
                    print(f"❌ Error scanning host: {e}")
        
        print(f"✅ Scan complete! Found {len(discovered_hosts)} active hosts out of {total_hosts} tested")
        return discovered_hosts
    
    def scan_multiple_networks(self, networks, deep_scan=False, progress_callback=None):
        """Scan multiple network ranges"""
        all_hosts = []
        
        scan_id = self.db_manager.start_scan_session(
            "network_discovery" if not deep_scan else "deep_scan",
            ", ".join(networks)
        )
        
        total_hosts_discovered = 0
        total_ports_scanned = 0
        
        for network in networks:
            print(f"\nScanning network: {network}")
            hosts = self.scan_network_range(network, deep_scan, progress_callback)
            all_hosts.extend(hosts)
            total_hosts_discovered += len(hosts)
        
        self.db_manager.end_scan_session(scan_id, total_hosts_discovered, total_ports_scanned)
        
        return all_hosts
