#!/usr/bin/env python3
"""
Real-time Network Security Dashboard
Provides live monitoring and alerting for network security events
"""

import json
import time
import sqlite3
from datetime import datetime, timedelta
from flask import Flask, render_template, jsonify, request, flash, redirect, url_for
from flask_socketio import SocketIO, emit
import threading
from security_monitor import NetworkSecurityMonitor, EmailNotificationHandler, WebhookNotificationHandler
from database import DatabaseManager
import logging

logger = logging.getLogger(__name__)

class SecurityDashboard:
    """Real-time security monitoring dashboard"""
    
    def __init__(self, app: Flask, socketio: SocketIO, db_manager: DatabaseManager):
        self.app = app
        self.socketio = socketio
        self.db_manager = db_manager
        self.security_monitor = NetworkSecurityMonitor(db_manager)
        
        # Configuration
        self.alert_settings = {
            'email_notifications': False,
            'webhook_notifications': False,
            'desktop_notifications': True,
            'email_recipients': [],
            'webhook_url': '',
            'alert_levels': ['HIGH', 'CRITICAL']
        }
        
        # Setup routes
        self._setup_routes()
        
        # Setup SocketIO events
        self._setup_socketio()
        
        # Start monitoring
        self.security_monitor.start_monitoring()
        
        # Start event broadcaster
        self._start_event_broadcaster()
    
    def _get_detailed_host_security(self):
        """Get comprehensive security analysis for all hosts"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # Get hosts with security metrics
            cursor.execute('''
                SELECT h.*, 
                       COUNT(DISTINCT p.port_number) as open_ports,
                       COUNT(DISTINCT se.id) as security_events,
                       MAX(se.timestamp) as last_security_event,
                       hp.security_score,
                       hp.risk_level,
                       hp.device_type,
                       hp.manufacturer
                FROM hosts h
                LEFT JOIN ports p ON h.id = p.host_id AND p.state = 'open'
                LEFT JOIN security_events se ON h.ip_address = se.source_ip 
                    AND se.timestamp > datetime('now', '-7 days')
                LEFT JOIN host_profiles hp ON h.id = hp.host_id
                GROUP BY h.id
                ORDER BY security_events DESC, open_ports DESC
            ''')
            
            hosts = []
            for row in cursor.fetchall():
                host = dict(row)
                
                # Calculate risk score
                risk_score = self._calculate_host_risk_score(host)
                host['calculated_risk_score'] = risk_score
                
                # Get suspicious indicators
                host['suspicious_indicators'] = self._get_host_suspicious_indicators(host)
                
                # Get recent security events
                host['recent_events'] = self._get_host_recent_events(host['id'])
                
                hosts.append(host)
            
            conn.close()
            return hosts
            
        except Exception as e:
            logger.error(f"Error getting detailed host security: {e}")
            return []
    
    def _get_network_statistics(self):
        """Get network-wide security statistics"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            stats = {}
            
            # Total hosts and active hosts
            cursor.execute("SELECT COUNT(*) FROM hosts")
            stats['total_hosts'] = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM hosts WHERE is_active = 1")
            stats['active_hosts'] = cursor.fetchone()[0]
            
            # Security events by severity (last 24 hours)
            cursor.execute('''
                SELECT severity, COUNT(*) as count 
                FROM security_events 
                WHERE timestamp > datetime('now', '-24 hours')
                GROUP BY severity
            ''')
            stats['events_24h'] = dict(cursor.fetchall())
            
            # Top threat sources
            cursor.execute('''
                SELECT source_ip, COUNT(*) as event_count
                FROM security_events 
                WHERE timestamp > datetime('now', '-7 days')
                GROUP BY source_ip 
                ORDER BY event_count DESC 
                LIMIT 10
            ''')
            stats['top_threat_sources'] = cursor.fetchall()
            
            # Port scan attempts
            cursor.execute('''
                SELECT COUNT(*) 
                FROM security_events 
                WHERE event_type = 'port_scan' 
                AND timestamp > datetime('now', '-24 hours')
            ''')
            stats['port_scans_24h'] = cursor.fetchone()[0]
            
            # New hosts discovered (last 7 days)
            cursor.execute('''
                SELECT COUNT(*) 
                FROM hosts 
                WHERE first_discovered > datetime('now', '-7 days')
            ''')
            stats['new_hosts_7d'] = cursor.fetchone()[0]
            
            conn.close()
            return stats
            
        except Exception as e:
            logger.error(f"Error getting network statistics: {e}")
            return {}
    
    def _get_threat_intelligence(self):
        """Get threat intelligence and indicators"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            intel = {}
            
            # Suspicious MAC addresses detected
            cursor.execute('''
                SELECT mac_address, COUNT(*) as host_count
                FROM hosts 
                WHERE mac_address IS NOT NULL
                GROUP BY mac_address
                HAVING host_count > 1
            ''')
            intel['duplicate_macs'] = cursor.fetchall()
            
            # Hosts with unusual port combinations
            cursor.execute('''
                SELECT h.ip_address, h.hostname, GROUP_CONCAT(p.port_number) as ports
                FROM hosts h
                JOIN ports p ON h.id = p.host_id
                WHERE p.state = 'open'
                GROUP BY h.id
                HAVING COUNT(p.port_number) > 10
            ''')
            intel['hosts_many_ports'] = cursor.fetchall()
            
            # Recently changed hostnames (potential spoofing)
            cursor.execute('''
                SELECT hh.host_id, h.ip_address, hh.old_value, hh.new_value, hh.timestamp
                FROM host_history hh
                JOIN hosts h ON hh.host_id = h.id
                WHERE hh.field_changed = 'hostname' 
                AND hh.timestamp > datetime('now', '-7 days')
                ORDER BY hh.timestamp DESC
            ''')
            intel['hostname_changes'] = cursor.fetchall()
            
            conn.close()
            return intel
            
        except Exception as e:
            logger.error(f"Error getting threat intelligence: {e}")
            return {}
    
    def _calculate_host_risk_score(self, host):
        """Calculate risk score for a host based on various factors"""
        score = 0
        
        # Base score for active host
        if host['is_active']:
            score += 10
        
        # Open ports contribute to risk
        open_ports = host.get('open_ports', 0)
        if open_ports > 20:
            score += 30
        elif open_ports > 10:
            score += 20
        elif open_ports > 5:
            score += 10
        
        # Security events increase risk significantly
        security_events = host.get('security_events', 0)
        score += security_events * 15
        
        # Unknown OS/vendor increases risk
        if not host.get('os_detection') or host.get('os_detection') == 'Unknown':
            score += 5
        
        if not host.get('vendor') or host.get('vendor') == 'Unknown':
            score += 5
        
        # No MAC address is suspicious
        if not host.get('mac_address'):
            score += 10
        
        return min(score, 100)  # Cap at 100
    
    def _get_host_suspicious_indicators(self, host):
        """Get suspicious indicators for a specific host"""
        indicators = []
        
        # Check for suspicious MAC
        if host.get('mac_address'):
            mac = host['mac_address'].replace('-', ':').replace('.', ':').upper()
            
            # Load suspicious MAC patterns
            suspicious_mac_patterns = self._load_suspicious_mac_patterns()
            
            # Check against known suspicious patterns
            mac_normalized = mac.replace(':', '')
            for pattern in suspicious_mac_patterns:
                pattern_normalized = pattern.replace(':', '')
                if self._mac_matches_pattern(mac_normalized, pattern_normalized):
                    indicators.append(f'Suspicious MAC Pattern: {mac} (matches {pattern})')
                    break
            
            # Check for locally administered address
            if len(mac) >= 2:
                first_octet = int(mac[:2], 16)
                if first_octet & 0x02:  # Locally administered bit
                    indicators.append('Locally Administered MAC Address')
                if first_octet & 0x01:  # Multicast bit
                    indicators.append('Multicast MAC Address')
            
            # Check for suspicious patterns
            if self._is_suspicious_mac_pattern(mac):
                indicators.append('Suspicious MAC Pattern Detected')
        
        # Check for many open ports
        open_ports = host.get('open_ports', 0)
        if open_ports > 20:
            indicators.append(f'High Port Count ({open_ports} open ports)')
        
        # Check for recent security events
        if host.get('security_events', 0) > 0:
            indicators.append(f"Security Events ({host['security_events']} in last 7 days)")
        
        # Check for unknown device
        if not host.get('vendor') or host.get('vendor') == 'Unknown':
            indicators.append('Unknown Vendor')
        
        return indicators
    
    def _load_suspicious_mac_patterns(self):
        """Load suspicious MAC address patterns from file"""
        patterns = []
        try:
            with open('suspicious_macs.txt', 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Extract just the MAC pattern (before any comment)
                        pattern = line.split('#')[0].strip().split()[0]
                        if self._is_valid_mac_pattern(pattern):
                            patterns.append(pattern.upper())
        except FileNotFoundError:
            logger.warning("suspicious_macs.txt not found")
        except Exception as e:
            logger.error(f"Error loading suspicious MAC patterns: {e}")
        
        return patterns
    
    def _is_valid_mac_pattern(self, pattern):
        """Check if a string is a valid MAC address pattern"""
        import re
        # Allow wildcards (X) in patterns
        mac_pattern = r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$|^([0-9A-Fa-fX]{2}[:-]){5}([0-9A-Fa-fX]{2})$'
        return bool(re.match(mac_pattern, pattern))
    
    def _mac_matches_pattern(self, mac_normalized, pattern_normalized):
        """Check if MAC matches pattern (supports X as wildcard)"""
        if len(mac_normalized) != len(pattern_normalized):
            return False
        
        for i, (m, p) in enumerate(zip(mac_normalized, pattern_normalized)):
            if p != 'X' and m.upper() != p.upper():
                return False
        
        return True
    
    def _is_suspicious_mac_pattern(self, mac):
        """Check for suspicious MAC patterns using heuristics"""
        mac_clean = mac.replace(':', '')
        
        # Check for repeating patterns
        if len(set(mac_clean)) <= 2:  # Only 1-2 unique characters
            return True
        
        # Check for obvious hacker patterns
        suspicious_substrings = [
            'DEAD', 'BEEF', 'CAFE', 'BABE', 'FACE', 'FADE', 
            'CODE', 'HACK', 'PWND', '1337', '31337', 'BADB',
            'D00D', 'FEED', 'C0DE', 'F00D'
        ]
        
        for substring in suspicious_substrings:
            if substring in mac_clean.upper():
                return True
        
        # Check for sequential patterns (like 123456789ABC)
        if self._is_sequential_pattern(mac_clean):
            return True
        
        return False
    
    def _is_sequential_pattern(self, mac_clean):
        """Check if MAC contains sequential hex patterns"""
        # Check for ascending sequences of 4+ characters
        for i in range(len(mac_clean) - 3):
            sequence = mac_clean[i:i+4]
            try:
                # Check if it's a sequential hex pattern
                values = [int(c, 16) for c in sequence]
                is_sequential = all(values[j] == values[0] + j for j in range(len(values)))
                if is_sequential and values[0] + 3 <= 15:  # Valid hex range
                    return True
            except ValueError:
                continue
        
        return False
    
    def _get_host_recent_events(self, host_id):
        """Get recent security events for a host"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT event_type, severity, description, timestamp
                FROM security_events se
                JOIN hosts h ON se.source_ip = h.ip_address
                WHERE h.id = ? 
                AND timestamp > datetime('now', '-7 days')
                ORDER BY timestamp DESC
                LIMIT 5
            ''', (host_id,))
            
            events = cursor.fetchall()
            conn.close()
            
            return [{'event_type': e[0], 'severity': e[1], 'description': e[2], 'timestamp': e[3]} for e in events]
            
        except Exception as e:
            logger.error(f"Error getting host recent events: {e}")
            return []
    
    def _analyze_host_security(self, host_id):
        """Perform detailed security analysis of a specific host"""
        try:
            conn = sqlite3.connect(self.db_manager.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # Get host details
            cursor.execute('SELECT * FROM hosts WHERE id = ?', (host_id,))
            host = dict(cursor.fetchone())
            
            # Get open ports
            cursor.execute('SELECT * FROM ports WHERE host_id = ? AND state = "open"', (host_id,))
            ports = [dict(row) for row in cursor.fetchall()]
            
            # Get security events
            cursor.execute('''
                SELECT * FROM security_events 
                WHERE source_ip = ? 
                ORDER BY timestamp DESC 
                LIMIT 20
            ''', (host['ip_address'],))
            events = [dict(row) for row in cursor.fetchall()]
            
            # Get host profile
            cursor.execute('SELECT * FROM host_profiles WHERE host_id = ?', (host_id,))
            profile_row = cursor.fetchone()
            profile = dict(profile_row) if profile_row else {}
            
            conn.close()
            
            # Compile security analysis
            analysis = {
                'host': host,
                'ports': ports,
                'events': events,
                'profile': profile,
                'risk_score': self._calculate_host_risk_score(host),
                'suspicious_indicators': self._get_host_suspicious_indicators(host),
                'recommendations': self._get_security_recommendations(host, ports, events)
            }
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error analyzing host security: {e}")
            return {}
    
    def _get_security_recommendations(self, host, ports, events):
        """Generate security recommendations for a host"""
        recommendations = []
        
        # Port-based recommendations
        if len(ports) > 10:
            recommendations.append({
                'type': 'warning',
                'title': 'High Port Count',
                'description': f'Host has {len(ports)} open ports. Consider closing unused services.',
                'priority': 'medium'
            })
        
        # Check for dangerous ports
        dangerous_ports = [21, 23, 135, 445, 1433, 3389, 5900]
        open_dangerous = [p for p in ports if p['port_number'] in dangerous_ports]
        if open_dangerous:
            port_list = ', '.join([str(p['port_number']) for p in open_dangerous])
            recommendations.append({
                'type': 'critical',
                'title': 'Dangerous Ports Open',
                'description': f'Potentially risky ports are open: {port_list}',
                'priority': 'high'
            })
        
        # Event-based recommendations
        if len(events) > 5:
            recommendations.append({
                'type': 'warning',
                'title': 'Multiple Security Events',
                'description': f'Host has generated {len(events)} security events recently.',
                'priority': 'high'
            })
        
        # MAC address recommendations
        if not host.get('mac_address'):
            recommendations.append({
                'type': 'info',
                'title': 'No MAC Address',
                'description': 'Consider investigating why MAC address is not detected.',
                'priority': 'low'
            })
        
        return recommendations
    
    def _setup_routes(self):
        """Setup Flask routes for security dashboard"""
        
        @self.app.route('/security')
        def security_dashboard():
            """Main security dashboard page"""
            dashboard_data = self.security_monitor.get_security_dashboard()
            
            # Get detailed host security information
            hosts_security = self._get_detailed_host_security()
            
            # Get network statistics
            network_stats = self._get_network_statistics()
            
            # Get threat intelligence
            threat_intel = self._get_threat_intelligence()
            
            return render_template('security_dashboard.html', 
                                 dashboard_data=dashboard_data,
                                 hosts_security=hosts_security,
                                 network_stats=network_stats,
                                 threat_intel=threat_intel,
                                 alert_settings=self.alert_settings)
        
        @self.app.route('/security/api/events')
        def get_security_events():
            """API endpoint for security events"""
            limit = request.args.get('limit', 50, type=int)
            severity = request.args.get('severity', '')
            
            try:
                conn = sqlite3.connect(self.db_manager.db_path)
                cursor = conn.cursor()
                
                query = '''
                    SELECT * FROM security_events 
                    WHERE timestamp > ?
                '''
                params = [datetime.now() - timedelta(days=7)]
                
                if severity:
                    query += ' AND severity = ?'
                    params.append(severity)
                
                query += ' ORDER BY timestamp DESC LIMIT ?'
                params.append(limit)
                
                cursor.execute(query, params)
                columns = [description[0] for description in cursor.description]
                events = [dict(zip(columns, row)) for row in cursor.fetchall()]
                conn.close()
                
                return jsonify({
                    'success': True,
                    'events': events,
                    'count': len(events)
                })
                
            except Exception as e:
                logger.error(f"Failed to get security events: {e}")
                return jsonify({'success': False, 'error': str(e)}), 500
        
        @self.app.route('/security/api/host/<int:host_id>')
        def get_host_security_details(host_id):
            """Get detailed security information for a specific host"""
            try:
                host_security = self._analyze_host_security(host_id)
                return jsonify({
                    'success': True,
                    'host_security': host_security
                })
            except Exception as e:
                logger.error(f"Failed to get host security details: {e}")
                return jsonify({'success': False, 'error': str(e)}), 500
        
        @self.app.route('/security/api/movements')
        def get_host_movements():
            """API endpoint for host movements"""
            limit = request.args.get('limit', 50, type=int)
            
            try:
                conn = sqlite3.connect(self.db_manager.db_path)
                cursor = conn.cursor()
                
                cursor.execute('''
                    SELECT * FROM host_movement_log 
                    WHERE timestamp > ?
                    ORDER BY timestamp DESC 
                    LIMIT ?
                ''', (datetime.now() - timedelta(days=7), limit))
                
                columns = [description[0] for description in cursor.description]
                movements = [dict(zip(columns, row)) for row in cursor.fetchall()]
                conn.close()
                
                return jsonify({
                    'success': True,
                    'movements': movements,
                    'count': len(movements)
                })
                
            except Exception as e:
                logger.error(f"Failed to get host movements: {e}")
                return jsonify({'success': False, 'error': str(e)}), 500
        
        @self.app.route('/security/api/settings', methods=['GET', 'POST'])
        def security_settings():
            """Security settings API"""
            if request.method == 'GET':
                return jsonify(self.alert_settings)
            
            elif request.method == 'POST':
                try:
                    data = request.get_json()
                    
                    # Update settings
                    if 'email_notifications' in data:
                        self.alert_settings['email_notifications'] = data['email_notifications']
                    
                    if 'email_recipients' in data:
                        self.alert_settings['email_recipients'] = data['email_recipients']
                    
                    if 'webhook_notifications' in data:
                        self.alert_settings['webhook_notifications'] = data['webhook_notifications']
                    
                    if 'webhook_url' in data:
                        self.alert_settings['webhook_url'] = data['webhook_url']
                    
                    if 'alert_levels' in data:
                        self.alert_settings['alert_levels'] = data['alert_levels']
                    
                    # Update notification handlers
                    self._update_notification_handlers()
                    
                    return jsonify({'success': True, 'message': 'Settings updated'})
                    
                except Exception as e:
                    logger.error(f"Failed to update settings: {e}")
                    return jsonify({'success': False, 'error': str(e)}), 500
        
        @self.app.route('/security/api/resolve/<int:event_id>', methods=['POST'])
        def resolve_security_event(event_id):
            """Mark security event as resolved"""
            try:
                conn = sqlite3.connect(self.db_manager.db_path)
                cursor = conn.cursor()
                
                cursor.execute('''
                    UPDATE security_events 
                    SET resolved = TRUE 
                    WHERE id = ?
                ''', (event_id,))
                
                conn.commit()
                conn.close()
                
                return jsonify({'success': True, 'message': 'Event resolved'})
                
            except Exception as e:
                logger.error(f"Failed to resolve event: {e}")
                return jsonify({'success': False, 'error': str(e)}), 500
        
        @self.app.route('/security/api/stats')
        def get_security_stats():
            """Get security statistics"""
            try:
                conn = sqlite3.connect(self.db_manager.db_path)
                cursor = conn.cursor()
                
                # Events by severity in last 24 hours
                cursor.execute('''
                    SELECT severity, COUNT(*) as count 
                    FROM security_events 
                    WHERE timestamp > ? 
                    GROUP BY severity
                ''', (datetime.now() - timedelta(hours=24),))
                
                severity_stats = dict(cursor.fetchall())
                
                # Events by type in last 7 days
                cursor.execute('''
                    SELECT event_type, COUNT(*) as count 
                    FROM security_events 
                    WHERE timestamp > ? 
                    GROUP BY event_type
                ''', (datetime.now() - timedelta(days=7),))
                
                type_stats = dict(cursor.fetchall())
                
                # Host movements by network
                cursor.execute('''
                    SELECT new_network, COUNT(*) as count 
                    FROM host_movement_log 
                    WHERE timestamp > ? 
                    GROUP BY new_network
                ''', (datetime.now() - timedelta(days=7),))
                
                movement_stats = dict(cursor.fetchall())
                conn.close()
                
                return jsonify({
                    'success': True,
                    'stats': {
                        'severity': severity_stats,
                        'event_types': type_stats,
                        'movements': movement_stats,
                        'monitoring_active': self.security_monitor.monitoring_active
                    }
                })
                
            except Exception as e:
                logger.error(f"Failed to get security stats: {e}")
                return jsonify({'success': False, 'error': str(e)}), 500
    
    def _setup_socketio(self):
        """Setup SocketIO events for real-time updates"""
        
        @self.socketio.on('connect')
        def handle_connect():
            """Handle client connection"""
            emit('status', {'message': 'Connected to security monitoring'})
            logger.info(f"Security dashboard client connected")
        
        @self.socketio.on('disconnect')
        def handle_disconnect():
            """Handle client disconnection"""
            logger.info(f"Security dashboard client disconnected")
        
        @self.socketio.on('get_live_data')
        def handle_get_live_data():
            """Send current dashboard data to client"""
            dashboard_data = self.security_monitor.get_security_dashboard()
            emit('dashboard_update', dashboard_data)
    
    def _start_event_broadcaster(self):
        """Start broadcasting security events to connected clients"""
        def broadcast_events():
            last_event_id = 0
            
            while True:
                try:
                    # Check for new events
                    conn = sqlite3.connect(self.db_manager.db_path)
                    cursor = conn.cursor()
                    
                    cursor.execute('''
                        SELECT * FROM security_events 
                        WHERE id > ? 
                        ORDER BY id ASC
                    ''', (last_event_id,))
                    
                    columns = [description[0] for description in cursor.description]
                    new_events = [dict(zip(columns, row)) for row in cursor.fetchall()]
                    conn.close()
                    
                    for event in new_events:
                        # Broadcast to connected clients
                        self.socketio.emit('new_security_event', event)
                        last_event_id = event['id']
                    
                    # Also broadcast dashboard updates periodically
                    dashboard_data = self.security_monitor.get_security_dashboard()
                    self.socketio.emit('dashboard_update', dashboard_data)
                    
                    time.sleep(5)  # Check every 5 seconds
                    
                except Exception as e:
                    logger.error(f"Error in event broadcaster: {e}")
                    time.sleep(30)
        
        # Start broadcaster thread
        broadcaster_thread = threading.Thread(target=broadcast_events, daemon=True)
        broadcaster_thread.start()
    
    def _update_notification_handlers(self):
        """Update notification handlers based on settings"""
        # Clear existing handlers
        self.security_monitor.notification_handlers.clear()
        
        # Add email handler if enabled
        if self.alert_settings['email_notifications'] and self.alert_settings['email_recipients']:
            # Note: These would need to be configured with actual SMTP settings
            email_handler = EmailNotificationHandler(
                smtp_server='smtp.gmail.com',
                smtp_port=587,
                username='your-email@gmail.com',  # Configure this
                password='your-app-password',     # Configure this
                recipients=self.alert_settings['email_recipients']
            )
            self.security_monitor.add_notification_handler(email_handler)
        
        # Add webhook handler if enabled
        if self.alert_settings['webhook_notifications'] and self.alert_settings['webhook_url']:
            webhook_handler = WebhookNotificationHandler(
                webhook_url=self.alert_settings['webhook_url']
            )
            self.security_monitor.add_notification_handler(webhook_handler)
    
    def shutdown(self):
        """Shutdown security monitoring"""
        self.security_monitor.stop_monitoring()
