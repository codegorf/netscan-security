#!/usr/bin/env python3
"""
Advanced Host Profiler
Comprehensive host discovery and profiling with detailed information gathering
"""

import socket
import subprocess
import time
import json
import re
import requests
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import platform
import threading

class HostProfiler:
    def __init__(self, db_manager):
        self.db_manager = db_manager
        self.timeout = 5
        self.max_workers = 20
        
    def profile_host_comprehensive(self, ip_address):
        """Perform comprehensive profiling of a host"""
        try:
            print(f"🔍 Starting comprehensive profiling of {ip_address}")
            
            # Get or create host ID
            host = self.db_manager.get_host_by_ip(ip_address)
            if not host:
                # Create basic host entry
                host_data = {'ip_address': ip_address, 'is_pingable': True}
                host_id = self.db_manager.add_or_update_host(host_data)
            else:
                host_id = host['id']
            
            # Gather basic connectivity info
            basic_info = self._gather_basic_info(ip_address)
            
            # Gather network information
            network_info = self._gather_network_info(ip_address)
            
            # Gather service information
            service_info = self._gather_service_info(ip_address)
            
            # Perform OS fingerprinting
            os_info = self._perform_os_fingerprinting(ip_address)
            
            # Gather device information
            device_info = self._gather_device_info(ip_address)
            
            # Performance metrics
            performance_metrics = self._gather_performance_metrics(ip_address)
            
            # Behavioral analysis
            behavioral_patterns = self._analyze_behavior(ip_address, host_id)
            
            # Combine all information
            comprehensive_profile = {
                **basic_info,
                **network_info,
                **service_info,
                **os_info,
                **device_info
            }
            
            # Update host with gathered info
            self.db_manager.add_or_update_host(comprehensive_profile)
            
            # Create detailed profile
            self.db_manager.create_or_update_host_profile(host_id, {
                'device_type': device_info.get('device_type'),
                'device_category': device_info.get('device_category'),
                'manufacturer': device_info.get('manufacturer'),
                'model': device_info.get('model'),
                'firmware_version': device_info.get('firmware_version'),
                'response_time_ms': performance_metrics.get('avg_response_time'),
                'security_score': self._calculate_security_score(service_info, os_info),
                'risk_level': self._assess_risk_level(service_info, os_info),
                'confidence_score': self._calculate_confidence_score(comprehensive_profile),
                'tags': ','.join(self._generate_tags(comprehensive_profile))
            })
            
            # Record metrics
            self.db_manager.record_host_metrics(host_id, performance_metrics)
            
            # Record behavioral patterns
            for pattern in behavioral_patterns:
                self.db_manager.add_behavioral_pattern(
                    host_id, 
                    pattern['type'], 
                    pattern['description'],
                    pattern.get('confidence', 0.0),
                    pattern.get('anomaly_score', 0.0)
                )
            
            # Record discovery event
            self.db_manager.add_host_history_event(
                host_id, 
                'comprehensive_scan', 
                f"Comprehensive profiling completed. Gathered {len(comprehensive_profile)} data points."
            )
            
            print(f"✅ Comprehensive profiling completed for {ip_address}")
            return comprehensive_profile
            
        except Exception as e:
            print(f"❌ Error profiling {ip_address}: {e}")
            return None

    def _gather_basic_info(self, ip_address):
        """Gather basic connectivity and naming information"""
        info = {'ip_address': ip_address}
        
        # Ping test with timing
        start_time = time.time()
        is_pingable = self._ping_host(ip_address)
        ping_time = (time.time() - start_time) * 1000
        
        info['is_pingable'] = is_pingable
        info['last_ping_time_ms'] = ping_time if is_pingable else None
        
        if is_pingable:
            # DNS reverse lookup
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
                info['hostname'] = hostname
                info['dns_name'] = hostname
            except:
                info['hostname'] = 'Unknown'
            
            # Get MAC address from ARP
            info['mac_address'] = self._get_mac_address(ip_address)
            
            # Try to get vendor from MAC
            if info['mac_address']:
                info['vendor'] = self._lookup_vendor(info['mac_address'])
        
        return info

    def _gather_network_info(self, ip_address):
        """Gather detailed network information"""
        info = {}
        
        # Try to detect IPv6
        try:
            # Simple IPv6 connectivity test
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.settimeout(2)
            # Try common IPv6 ports
            for port in [80, 443, 22]:
                try:
                    result = sock.connect_ex((ip_address, port))
                    if result == 0:
                        info['ipv6_enabled'] = True
                        break
                except:
                    continue
            sock.close()
        except:
            info['ipv6_enabled'] = False
        
        # Network segment analysis
        network_parts = ip_address.split('.')
        if len(network_parts) == 4:
            info['network_segment'] = f"{network_parts[0]}.{network_parts[1]}.{network_parts[2]}.0/24"
            
            # Classify network type
            if network_parts[0] == '192' and network_parts[1] == '168':
                info['network_type'] = 'Private (RFC 1918)'
            elif network_parts[0] == '10':
                info['network_type'] = 'Private (RFC 1918)'
            elif network_parts[0] == '172' and 16 <= int(network_parts[1]) <= 31:
                info['network_type'] = 'Private (RFC 1918)'
            else:
                info['network_type'] = 'Public'
        
        return info

    def _gather_service_info(self, ip_address):
        """Gather information about running services"""
        info = {}
        open_ports = []
        services = []
        
        # Common ports to scan
        common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3389, 5432, 3306, 8080, 8443]
        
        print(f"  🔍 Scanning {len(common_ports)} common ports on {ip_address}")
        
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(self._scan_port, ip_address, port): port for port in common_ports}
            
            for future in futures:
                port = futures[future]
                try:
                    result = future.result(timeout=3)
                    if result['open']:
                        open_ports.append(port)
                        
                        # Try to identify service
                        service_info = self._identify_service(ip_address, port)
                        if service_info:
                            services.append({
                                'port': port,
                                'service': service_info.get('service'),
                                'version': service_info.get('version'),
                                'banner': service_info.get('banner')
                            })
                            
                            # Store in database
                            self.db_manager.add_port_info(
                                self.db_manager.get_host_by_ip(ip_address)['id'],
                                {
                                    'port_number': port,
                                    'protocol': 'tcp',
                                    'state': 'open',
                                    'service': service_info.get('service'),
                                    'version': service_info.get('version'),
                                    'banner': service_info.get('banner')
                                }
                            )
                            
                except TimeoutError:
                    continue
                except Exception as e:
                    continue
        
        info['open_ports'] = open_ports
        info['port_count'] = len(open_ports)
        info['services'] = services
        
        return info

    def _perform_os_fingerprinting(self, ip_address):
        """Attempt to identify the operating system"""
        info = {}
        
        # TTL-based OS detection
        ttl = self._get_ttl(ip_address)
        if ttl:
            if ttl <= 64:
                info['os_family'] = 'Linux/Unix'
            elif ttl <= 128:
                info['os_family'] = 'Windows'
            else:
                info['os_family'] = 'Network Device'
            
            info['ttl'] = ttl
        
        # HTTP server header analysis
        try:
            response = requests.get(f"http://{ip_address}", timeout=3, allow_redirects=False)
            server_header = response.headers.get('Server', '')
            if server_header:
                info['http_server'] = server_header
                
                # OS hints from server header
                if 'IIS' in server_header or 'Microsoft' in server_header:
                    info['os_detection'] = 'Windows Server'
                elif 'Apache' in server_header and 'Ubuntu' in server_header:
                    info['os_detection'] = 'Ubuntu Linux'
                elif 'nginx' in server_header:
                    info['os_detection'] = 'Linux (nginx)'
                
        except:
            pass
        
        # SMB/NetBIOS detection for Windows
        try:
            if self._check_smb(ip_address):
                info['smb_enabled'] = True
                info['os_detection'] = 'Windows'
        except:
            info['smb_enabled'] = False
        
        return info

    def _gather_device_info(self, ip_address):
        """Try to determine device type and characteristics"""
        info = {}
        
        # Analyze open ports to determine device type
        host = self.db_manager.get_host_by_ip(ip_address)
        if host:
            # Get ports from database
            host_details = self.db_manager.get_host_details(host['id'])
            if host_details and host_details['ports']:
                ports = [p['port_number'] for p in host_details['ports']]
                
                # Device classification based on port patterns
                if 80 in ports or 443 in ports:
                    if 22 in ports:
                        info['device_category'] = 'Server'
                        info['device_type'] = 'Web Server'
                    else:
                        info['device_category'] = 'Network Device'
                        info['device_type'] = 'Router/Switch'
                
                if 3389 in ports:  # RDP
                    info['device_category'] = 'Computer'
                    info['device_type'] = 'Windows Desktop/Server'
                
                if 22 in ports and not (80 in ports or 443 in ports):
                    info['device_category'] = 'Server'
                    info['device_type'] = 'SSH Server'
                
                if 135 in ports or 445 in ports:  # Windows services
                    info['device_category'] = 'Computer'
                    info['device_type'] = 'Windows Computer'
                
                # IoT device detection
                if len(ports) == 1 and 80 in ports:
                    info['device_category'] = 'IoT Device'
                    info['device_type'] = 'Web-enabled IoT'
        
        # Try UPnP discovery
        upnp_info = self._try_upnp_discovery(ip_address)
        if upnp_info:
            info.update(upnp_info)
        
        return info

    def _gather_performance_metrics(self, ip_address):
        """Gather performance and connectivity metrics"""
        metrics = {}
        
        # Multiple ping tests for better statistics
        ping_times = []
        packet_loss = 0
        
        for i in range(5):
            start_time = time.time()
            if self._ping_host(ip_address):
                ping_time = (time.time() - start_time) * 1000
                ping_times.append(ping_time)
            else:
                packet_loss += 1
            time.sleep(0.1)
        
        if ping_times:
            metrics['avg_response_time'] = sum(ping_times) / len(ping_times)
            metrics['min_response_time'] = min(ping_times)
            metrics['max_response_time'] = max(ping_times)
            metrics['jitter_ms'] = max(ping_times) - min(ping_times)
        
        metrics['packet_loss_percent'] = (packet_loss / 5) * 100
        
        # TCP connection timing
        try:
            start_time = time.time()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            result = sock.connect_ex((ip_address, 80))
            if result == 0:
                metrics['tcp_connection_time_ms'] = (time.time() - start_time) * 1000
            sock.close()
        except:
            pass
        
        return metrics

    def _analyze_behavior(self, ip_address, host_id):
        """Analyze behavioral patterns"""
        patterns = []
        
        # Check if this is a new discovery or returning host
        existing_host = self.db_manager.get_host_by_ip(ip_address)
        if existing_host:
            last_seen = existing_host.get('last_seen')
            if last_seen:
                # Convert string to datetime for comparison
                last_seen_dt = datetime.fromisoformat(last_seen.replace('Z', '+00:00'))
                time_diff = datetime.now() - last_seen_dt
                
                if time_diff.days > 7:
                    patterns.append({
                        'type': 'reappearance',
                        'description': f'Host reappeared after {time_diff.days} days',
                        'confidence': 0.8
                    })
        
        # Analyze port patterns
        host_details = self.db_manager.get_host_details(host_id)
        if host_details and host_details['ports']:
            open_ports = [p['port_number'] for p in host_details['ports']]
            
            # Unusual port combinations
            if 22 in open_ports and 3389 in open_ports:
                patterns.append({
                    'type': 'unusual_config',
                    'description': 'Both SSH and RDP enabled - unusual configuration',
                    'confidence': 0.7,
                    'anomaly_score': 0.5
                })
            
            # Many open ports might indicate server
            if len(open_ports) > 10:
                patterns.append({
                    'type': 'high_port_count',
                    'description': f'{len(open_ports)} open ports detected - likely server',
                    'confidence': 0.9
                })
        
        return patterns

    # Helper methods
    def _ping_host(self, ip_address):
        """Ping a host to check if it's reachable"""
        try:
            if platform.system().lower() == 'windows':
                result = subprocess.run(['ping', '-n', '1', '-w', '1000', ip_address], 
                                      capture_output=True, timeout=3)
            else:
                result = subprocess.run(['ping', '-c', '1', '-W', '1', ip_address], 
                                      capture_output=True, timeout=3)
            return result.returncode == 0
        except:
            return False

    def _get_mac_address(self, ip_address):
        """Get MAC address from ARP table"""
        try:
            if platform.system().lower() == 'windows':
                result = subprocess.run(['arp', '-a', ip_address], capture_output=True, text=True, timeout=3)
            else:
                result = subprocess.run(['arp', '-n', ip_address], capture_output=True, text=True, timeout=3)
            
            if result.returncode == 0:
                # Parse MAC address from output
                output = result.stdout
                mac_pattern = r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}'
                match = re.search(mac_pattern, output)
                if match:
                    return match.group(0).replace('-', ':').lower()
        except:
            pass
        return None

    def _lookup_vendor(self, mac_address):
        """Look up vendor from MAC address"""
        # Simple vendor lookup - in production, use OUI database
        oui = mac_address[:8].replace(':', '').upper()
        vendor_map = {
            '00D0C9': 'Intel',
            '00E018': 'RealTek',
            '001B63': 'Apple',
            '54A050': 'Apple',
            # Add more as needed
        }
        return vendor_map.get(oui, 'Unknown')

    def _scan_port(self, ip_address, port):
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((ip_address, port))
            sock.close()
            return {'port': port, 'open': result == 0}
        except:
            return {'port': port, 'open': False}

    def _identify_service(self, ip_address, port):
        """Try to identify the service running on a port"""
        service_info = {}
        
        # Common service mappings
        service_map = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 135: 'RPC', 139: 'NetBIOS', 143: 'IMAP',
            443: 'HTTPS', 445: 'SMB', 993: 'IMAPS', 995: 'POP3S',
            1433: 'MSSQL', 3389: 'RDP', 5432: 'PostgreSQL', 3306: 'MySQL',
            8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
        }
        
        service_info['service'] = service_map.get(port, 'Unknown')
        
        # Try to grab banner
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((ip_address, port))
            
            if port in [21, 22, 25, 110]:  # Services that send banners
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                if banner:
                    service_info['banner'] = banner
                    # Extract version info from banner
                    if 'OpenSSH' in banner:
                        service_info['version'] = banner.split()[0]
            
            sock.close()
        except:
            pass
        
        return service_info

    def _get_ttl(self, ip_address):
        """Get TTL value from ping"""
        try:
            if platform.system().lower() == 'windows':
                result = subprocess.run(['ping', '-n', '1', ip_address], 
                                      capture_output=True, text=True, timeout=3)
                if result.returncode == 0:
                    ttl_match = re.search(r'TTL=(\d+)', result.stdout)
                    if ttl_match:
                        return int(ttl_match.group(1))
            else:
                result = subprocess.run(['ping', '-c', '1', ip_address], 
                                      capture_output=True, text=True, timeout=3)
                if result.returncode == 0:
                    ttl_match = re.search(r'ttl=(\d+)', result.stdout)
                    if ttl_match:
                        return int(ttl_match.group(1))
        except:
            pass
        return None

    def _check_smb(self, ip_address):
        """Check if SMB is enabled"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((ip_address, 445))
            sock.close()
            return result == 0
        except:
            return False

    def _try_upnp_discovery(self, ip_address):
        """Try UPnP discovery for device information"""
        # Simple UPnP discovery - would need more sophisticated implementation
        return {}

    def _calculate_security_score(self, service_info, os_info):
        """Calculate a security score based on discovered services and OS"""
        score = 100
        
        # Deduct points for risky services
        risky_services = {
            21: 20,   # FTP
            23: 30,   # Telnet
            135: 15,  # RPC
            445: 10,  # SMB
        }
        
        open_ports = service_info.get('open_ports', [])
        for port in open_ports:
            if port in risky_services:
                score -= risky_services[port]
        
        # Deduct points for too many open ports
        if len(open_ports) > 20:
            score -= 20
        
        return max(0, score)

    def _assess_risk_level(self, service_info, os_info):
        """Assess overall risk level"""
        score = self._calculate_security_score(service_info, os_info)
        
        if score >= 80:
            return 'low'
        elif score >= 60:
            return 'medium'
        elif score >= 40:
            return 'high'
        else:
            return 'critical'

    def _calculate_confidence_score(self, profile_data):
        """Calculate confidence in the profiling results"""
        # Count how many data points we successfully gathered
        data_points = sum(1 for v in profile_data.values() if v is not None and v != 'Unknown')
        total_possible = len(profile_data)
        
        return (data_points / total_possible) if total_possible > 0 else 0.0

    def _generate_tags(self, profile_data):
        """Generate relevant tags for the host"""
        tags = []
        
        if profile_data.get('device_type'):
            tags.append(profile_data['device_type'].lower().replace(' ', '_'))
        
        if profile_data.get('os_family'):
            tags.append(profile_data['os_family'].lower().replace('/', '_'))
        
        if profile_data.get('vendor') and profile_data['vendor'] != 'Unknown':
            tags.append(profile_data['vendor'].lower())
        
        open_ports = profile_data.get('open_ports', [])
        if 80 in open_ports or 443 in open_ports:
            tags.append('web_server')
        if 22 in open_ports:
            tags.append('ssh_enabled')
        if 3389 in open_ports:
            tags.append('rdp_enabled')
        
        return tags
