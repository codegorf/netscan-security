#!/usr/bin/env python3
"""
Advanced Network Security Monitor
Tracks host movements, detects anomalies, and monitors for potential attacks
"""

import time
import json
import logging
import sqlite3
from datetime import datetime, timedelta
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Set, Tuple
import threading
import smtplib
import email.mime.text
import email.mime.multipart
import subprocess
import re
from database import DatabaseManager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('security_monitor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

@dataclass
class SecurityEvent:
    """Represents a security-related network event"""
    event_type: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    source_ip: str
    mac_address: str
    description: str
    timestamp: datetime
    network_segment: str
    additional_data: Dict = None
    
    def to_dict(self):
        data = asdict(self)
        data['timestamp'] = self.timestamp.isoformat()
        return data

class NetworkSecurityMonitor:
    """Advanced network security monitoring system"""
    
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
        self.known_hosts = {}  # ip -> {mac, last_seen, network, vendor}
        self.arp_table_history = deque(maxlen=1000)  # Keep last 1000 ARP entries
        self.security_events = deque(maxlen=10000)  # Keep last 10k events
        self.suspicious_activity = defaultdict(list)
        self.notification_handlers = []
        self.monitoring_active = False
        self.monitor_thread = None
        
        # Security thresholds
        self.mac_change_threshold = 5  # Minutes between MAC changes to flag as suspicious
        self.new_device_alert = True
        self.movement_tracking = True
        self.arp_spoofing_detection = True
        
        # Initialize database tables
        self._init_security_tables()
        
    def _init_security_tables(self):
        """Initialize security monitoring database tables"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    mac_address TEXT,
                    description TEXT NOT NULL,
                    timestamp DATETIME NOT NULL,
                    network_segment TEXT,
                    additional_data TEXT,
                    resolved BOOLEAN DEFAULT FALSE
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS host_movement_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mac_address TEXT NOT NULL,
                    old_ip TEXT,
                    new_ip TEXT,
                    old_network TEXT,
                    new_network TEXT,
                    timestamp DATETIME NOT NULL,
                    vendor TEXT
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS arp_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    mac_address TEXT NOT NULL,
                    network_segment TEXT,
                    timestamp DATETIME NOT NULL,
                    interface TEXT
                )
            ''')
            
            conn.commit()
            conn.close()
            logger.info("Security monitoring tables initialized")
            
        except Exception as e:
            logger.error(f"Failed to initialize security tables: {e}")
    
    def add_notification_handler(self, handler):
        """Add a notification handler (email, webhook, etc.)"""
        self.notification_handlers.append(handler)
    
    def log_security_event(self, event: SecurityEvent):
        """Log a security event to database and trigger notifications"""
        try:
            # Insert into database
            additional_data_json = json.dumps(event.additional_data) if event.additional_data else None
            
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO security_events 
                (event_type, severity, source_ip, mac_address, description, timestamp, network_segment, additional_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                event.event_type, event.severity, event.source_ip, event.mac_address,
                event.description, event.timestamp, event.network_segment, additional_data_json
            ))
            
            conn.commit()
            conn.close()
            
            # Add to in-memory queue
            self.security_events.append(event)
            
            # Log to file
            logger.warning(f"SECURITY EVENT [{event.severity}]: {event.description}")
            
            # Trigger notifications for HIGH/CRITICAL events
            if event.severity in ['HIGH', 'CRITICAL']:
                self._send_notifications(event)
                
        except Exception as e:
            logger.error(f"Failed to log security event: {e}")
    
    def _send_notifications(self, event: SecurityEvent):
        """Send notifications for security events"""
        for handler in self.notification_handlers:
            try:
                handler(event)
            except Exception as e:
                logger.error(f"Notification handler failed: {e}")
    
    def detect_host_movement(self, current_hosts: Dict):
        """Detect when hosts move between networks or change IPs"""
        movements_detected = []
        
        for ip, host_info in current_hosts.items():
            mac = host_info.get('mac_address')
            if not mac or mac == '00:00:00:00:00:00':
                continue
                
            network = self._get_network_segment(ip)
            
            # Check if this MAC was seen before with different IP
            for known_ip, known_info in self.known_hosts.items():
                if (known_info.get('mac_address') == mac and 
                    known_ip != ip and
                    known_info.get('last_seen', datetime.min) > datetime.now() - timedelta(hours=24)):
                    
                    # Host moved!
                    old_network = self._get_network_segment(known_ip)
                    
                    # Log movement
                    self._log_host_movement(mac, known_ip, ip, old_network, network, host_info.get('vendor'))
                    
                    # Create security event
                    event = SecurityEvent(
                        event_type="HOST_MOVEMENT",
                        severity="MEDIUM" if old_network != network else "LOW",
                        source_ip=ip,
                        mac_address=mac,
                        description=f"Device {mac} moved from {known_ip} ({old_network}) to {ip} ({network})",
                        timestamp=datetime.now(),
                        network_segment=network,
                        additional_data={
                            'old_ip': known_ip,
                            'old_network': old_network,
                            'vendor': host_info.get('vendor', 'Unknown')
                        }
                    )
                    
                    self.log_security_event(event)
                    movements_detected.append(event)
                    
                    # Update known hosts
                    del self.known_hosts[known_ip]
                    break
            
            # Update known hosts with current info
            self.known_hosts[ip] = {
                'mac_address': mac,
                'last_seen': datetime.now(),
                'network': network,
                'vendor': host_info.get('vendor', 'Unknown'),
                'hostname': host_info.get('hostname', 'Unknown')
            }
        
        return movements_detected
    
    def detect_arp_spoofing(self):
        """Detect potential ARP spoofing attacks"""
        suspicious_entries = []
        
        try:
            # Get current ARP table
            arp_entries = self._get_arp_table()
            current_time = datetime.now()
            
            # Check for duplicate IPs with different MACs (potential ARP spoofing)
            ip_mac_map = defaultdict(set)
            for entry in arp_entries:
                ip_mac_map[entry['ip']].add(entry['mac'])
            
            for ip, macs in ip_mac_map.items():
                if len(macs) > 1:
                    # Multiple MACs for same IP - potential ARP spoofing
                    event = SecurityEvent(
                        event_type="ARP_SPOOFING_DETECTED",
                        severity="HIGH",
                        source_ip=ip,
                        mac_address=', '.join(macs),
                        description=f"Multiple MAC addresses detected for IP {ip}: {', '.join(macs)}",
                        timestamp=current_time,
                        network_segment=self._get_network_segment(ip),
                        additional_data={'macs': list(macs)}
                    )
                    
                    self.log_security_event(event)
                    suspicious_entries.append(event)
            
            # Store ARP history
            for entry in arp_entries:
                self._store_arp_entry(entry)
            
            # Check for rapid MAC changes for same IP
            self._check_rapid_mac_changes()
            
        except Exception as e:
            logger.error(f"ARP spoofing detection failed: {e}")
        
        return suspicious_entries
    
    def detect_new_devices(self, current_hosts: Dict):
        """Detect and alert on new devices joining the network"""
        new_devices = []
        
        for ip, host_info in current_hosts.items():
            mac = host_info.get('mac_address')
            if not mac or mac == '00:00:00:00:00:00':
                continue
            
            # Check if this is a completely new MAC address
            is_new_device = True
            for known_info in self.known_hosts.values():
                if known_info.get('mac_address') == mac:
                    is_new_device = False
                    break
            
            if is_new_device:
                network = self._get_network_segment(ip)
                vendor = host_info.get('vendor', 'Unknown')
                
                event = SecurityEvent(
                    event_type="NEW_DEVICE_DETECTED",
                    severity="LOW",
                    source_ip=ip,
                    mac_address=mac,
                    description=f"New device detected: {vendor} device with MAC {mac} at {ip}",
                    timestamp=datetime.now(),
                    network_segment=network,
                    additional_data={
                        'vendor': vendor,
                        'hostname': host_info.get('hostname', 'Unknown')
                    }
                )
                
                self.log_security_event(event)
                new_devices.append(event)
        
        return new_devices
    
    def detect_suspicious_patterns(self):
        """Detect suspicious network patterns"""
        suspicious_patterns = []
        
        try:
            # Check for devices with suspicious MAC patterns
            suspicious_patterns.extend(self._check_suspicious_macs())
            
            # Check for rapid scanning activities
            suspicious_patterns.extend(self._check_port_scanning())
            
            # Check for unusual traffic patterns
            suspicious_patterns.extend(self._check_traffic_anomalies())
            
        except Exception as e:
            logger.error(f"Pattern detection failed: {e}")
        
        return suspicious_patterns
    
    def _check_suspicious_macs(self):
        """Check for suspicious MAC address patterns"""
        suspicious = []
        
        for ip, host_info in self.known_hosts.items():
            mac = host_info.get('mac_address', '')
            
            # Check for locally administered MAC addresses (potentially spoofed)
            if len(mac) >= 2 and mac[1].upper() in ['2', '6', 'A', 'E']:
                event = SecurityEvent(
                    event_type="SUSPICIOUS_MAC",
                    severity="MEDIUM",
                    source_ip=ip,
                    mac_address=mac,
                    description=f"Locally administered MAC address detected: {mac} (potentially spoofed)",
                    timestamp=datetime.now(),
                    network_segment=self._get_network_segment(ip),
                    additional_data={'mac_type': 'locally_administered'}
                )
                suspicious.append(event)
            
            # Check for sequential or patterned MACs
            if self._is_sequential_mac(mac):
                event = SecurityEvent(
                    event_type="SUSPICIOUS_MAC",
                    severity="MEDIUM",
                    source_ip=ip,
                    mac_address=mac,
                    description=f"Sequential/patterned MAC address detected: {mac}",
                    timestamp=datetime.now(),
                    network_segment=self._get_network_segment(ip),
                    additional_data={'mac_type': 'sequential'}
                )
                suspicious.append(event)
        
        return suspicious
    
    def _check_port_scanning(self):
        """Check for potential port scanning activities"""
        # This would require integration with port scan history
        # For now, return empty list - can be enhanced later
        return []
    
    def _check_traffic_anomalies(self):
        """Check for unusual traffic patterns"""
        # This would require network traffic analysis
        # For now, return empty list - can be enhanced later
        return []
    
    def _check_rapid_mac_changes(self):
        """Check for rapid MAC address changes for same IP"""
        try:
            # Query recent ARP history for rapid changes
            cutoff_time = datetime.now() - timedelta(minutes=self.mac_change_threshold)
            
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT ip_address, mac_address, timestamp, COUNT(*) as change_count
                FROM arp_history 
                WHERE timestamp > ?
                GROUP BY ip_address
                HAVING COUNT(DISTINCT mac_address) > 2
                ORDER BY change_count DESC
            ''', (cutoff_time,))
            
            rapid_changes = cursor.fetchall()
            conn.close()
            
            for change in rapid_changes:
                ip, mac, timestamp, count = change
                
                event = SecurityEvent(
                    event_type="RAPID_MAC_CHANGE",
                    severity="HIGH",
                    source_ip=ip,
                    mac_address=mac,
                    description=f"Rapid MAC address changes detected for IP {ip} ({count} changes in {self.mac_change_threshold} minutes)",
                    timestamp=datetime.now(),
                    network_segment=self._get_network_segment(ip),
                    additional_data={'change_count': count}
                )
                
                self.log_security_event(event)
                
        except Exception as e:
            logger.error(f"Rapid MAC change detection failed: {e}")
    
    def _get_arp_table(self):
        """Get current ARP table from system"""
        arp_entries = []
        
        try:
            # macOS/Linux ARP command with shorter timeout
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=3)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if line.strip():
                        # Parse ARP entries: hostname (ip) at mac on interface
                        match = re.search(r'\(([0-9.]+)\) at ([0-9a-f:]+)', line, re.IGNORECASE)
                        if match:
                            ip, mac = match.groups()
                            interface_match = re.search(r'on (\w+)', line)
                            interface = interface_match.group(1) if interface_match else 'unknown'
                            
                            arp_entries.append({
                                'ip': ip,
                                'mac': mac.lower(),
                                'interface': interface,
                                'timestamp': datetime.now()
                            })
            else:
                logger.warning(f"ARP command returned error: {result.stderr}")
        
        except subprocess.TimeoutExpired:
            logger.warning("ARP command timed out - using database hosts instead")
            # Fallback: use database hosts as ARP entries
            hosts = self.db_manager.get_all_hosts()
            for host in hosts:
                if host.get('mac_address') and host.get('mac_address') != '00:00:00:00:00:00':
                    arp_entries.append({
                        'ip': host['ip_address'],
                        'mac': host['mac_address'].lower(),
                        'interface': 'database',
                        'timestamp': datetime.now()
                    })
            logger.info(f"Using {len(arp_entries)} database hosts as ARP fallback")
        
        except Exception as e:
            logger.error(f"Failed to get ARP table: {e}")
            # Fallback to database
            hosts = self.db_manager.get_all_hosts()
            for host in hosts:
                if host.get('mac_address') and host.get('mac_address') != '00:00:00:00:00:00':
                    arp_entries.append({
                        'ip': host['ip_address'],
                        'mac': host['mac_address'].lower(),
                        'interface': 'database',
                        'timestamp': datetime.now()
                    })
        
        return arp_entries
    
    def _store_arp_entry(self, entry):
        """Store ARP entry in history"""
        try:
            network = self._get_network_segment(entry['ip'])
            
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO arp_history (ip_address, mac_address, network_segment, timestamp, interface)
                VALUES (?, ?, ?, ?, ?)
            ''', (entry['ip'], entry['mac'], network, entry['timestamp'], entry['interface']))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.error(f"Failed to store ARP entry: {e}")
    
    def _log_host_movement(self, mac, old_ip, new_ip, old_network, new_network, vendor):
        """Log host movement to database"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO host_movement_log (mac_address, old_ip, new_ip, old_network, new_network, timestamp, vendor)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (mac, old_ip, new_ip, old_network, new_network, datetime.now(), vendor))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.error(f"Failed to log host movement: {e}")
    
    def _get_network_segment(self, ip: str) -> str:
        """Determine network segment from IP address"""
        if ip.startswith('192.168.0.'):
            return '192.168.0.0/24'
        elif ip.startswith('192.168.1.'):
            return '192.168.1.0/24'
        elif ip.startswith('127.'):
            return 'localhost'
        else:
            return 'unknown'
    
    def _is_sequential_mac(self, mac: str) -> bool:
        """Check if MAC address appears to be sequential/patterned"""
        if not mac or len(mac) < 17:
            return False
        
        # Remove colons and convert to lowercase
        clean_mac = mac.replace(':', '').lower()
        
        # Check for obvious patterns
        patterns = [
            '000000000000', '111111111111', '222222222222',
            '333333333333', '444444444444', '555555555555',
            '666666666666', '777777777777', '888888888888',
            '999999999999', 'aaaaaaaaaaaa', 'bbbbbbbbbbbb',
            'cccccccccccc', 'dddddddddddd', 'eeeeeeeeeeee',
            'ffffffffffff'
        ]
        
        return clean_mac in patterns
    
    def start_monitoring(self):
        """Start continuous security monitoring"""
        if self.monitoring_active:
            logger.warning("Security monitoring is already active")
            return
        
        self.monitoring_active = True
        self.monitor_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self.monitor_thread.start()
        logger.info("Security monitoring started")
    
    def stop_monitoring(self):
        """Stop security monitoring"""
        self.monitoring_active = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        logger.info("Security monitoring stopped")
    
    def _monitoring_loop(self):
        """Main monitoring loop"""
        while self.monitoring_active:
            try:
                # Get current hosts from database
                current_hosts = {}
                hosts = self.db_manager.get_all_hosts()
                
                for host in hosts:
                    current_hosts[host['ip_address']] = host
                
                # Perform security checks
                if self.movement_tracking:
                    self.detect_host_movement(current_hosts)
                
                if self.new_device_alert:
                    self.detect_new_devices(current_hosts)
                
                if self.arp_spoofing_detection:
                    self.detect_arp_spoofing()
                
                # Check for suspicious patterns
                self.detect_suspicious_patterns()
                
                # Sleep before next check
                time.sleep(30)  # Check every 30 seconds
                
            except Exception as e:
                logger.error(f"Error in monitoring loop: {e}")
                time.sleep(60)  # Wait longer on error
    
    def get_security_dashboard(self):
        """Get security dashboard data"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            # Recent security events
            cursor.execute('''
                SELECT * FROM security_events 
                WHERE timestamp > ? 
                ORDER BY timestamp DESC 
                LIMIT 50
            ''', (datetime.now() - timedelta(hours=24),))
            
            columns = [description[0] for description in cursor.description]
            recent_events = [dict(zip(columns, row)) for row in cursor.fetchall()]
            
            # Host movements in last 24 hours
            cursor.execute('''
                SELECT * FROM host_movement_log 
                WHERE timestamp > ? 
                ORDER BY timestamp DESC
            ''', (datetime.now() - timedelta(hours=24),))
            
            columns = [description[0] for description in cursor.description]
            recent_movements = [dict(zip(columns, row)) for row in cursor.fetchall()]
            
            conn.close()
            
            # Security summary
            summary = {
                'total_events_24h': len(recent_events),
                'critical_events': len([e for e in recent_events if e.get('severity') == 'CRITICAL']),
                'high_events': len([e for e in recent_events if e.get('severity') == 'HIGH']),
                'host_movements': len(recent_movements),
                'monitoring_active': self.monitoring_active,
                'known_hosts': len(self.known_hosts)
            }
            
            return {
                'summary': summary,
                'recent_events': recent_events,
                'recent_movements': recent_movements
            }
            
        except Exception as e:
            logger.error(f"Failed to get security dashboard: {e}")
            return {'summary': {}, 'recent_events': [], 'recent_movements': []}

# Notification handlers
class EmailNotificationHandler:
    """Email notification handler for security events"""
    
    def __init__(self, smtp_server, smtp_port, username, password, recipients):
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.username = username
        self.password = password
        self.recipients = recipients if isinstance(recipients, list) else [recipients]
    
    def __call__(self, event: SecurityEvent):
        """Send email notification"""
        try:
            msg = email.mime.multipart.MIMEMultipart()
            msg['From'] = self.username
            msg['To'] = ', '.join(self.recipients)
            msg['Subject'] = f"Network Security Alert - {event.severity}: {event.event_type}"
            
            body = f"""
Network Security Alert

Event Type: {event.event_type}
Severity: {event.severity}
Time: {event.timestamp}
Source IP: {event.source_ip}
MAC Address: {event.mac_address}
Network: {event.network_segment}

Description:
{event.description}

Additional Data:
{json.dumps(event.additional_data, indent=2) if event.additional_data else 'None'}

This is an automated alert from your network security monitoring system.
"""
            
            msg.attach(email.mime.text.MIMEText(body, 'plain'))
            
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.username, self.password)
                server.send_message(msg)
            
            logger.info(f"Email notification sent for {event.event_type}")
            
        except Exception as e:
            logger.error(f"Failed to send email notification: {e}")

class WebhookNotificationHandler:
    """Webhook notification handler for security events"""
    
    def __init__(self, webhook_url, headers=None):
        self.webhook_url = webhook_url
        self.headers = headers or {'Content-Type': 'application/json'}
    
    def __call__(self, event: SecurityEvent):
        """Send webhook notification"""
        try:
            import requests
            
            payload = event.to_dict()
            response = requests.post(
                self.webhook_url,
                json=payload,
                headers=self.headers,
                timeout=10
            )
            
            if response.status_code == 200:
                logger.info(f"Webhook notification sent for {event.event_type}")
            else:
                logger.error(f"Webhook notification failed: {response.status_code}")
                
        except Exception as e:
            logger.error(f"Failed to send webhook notification: {e}")
