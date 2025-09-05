import sqlite3
import os
from datetime import datetime

class DatabaseManager:
    def __init__(self, db_path="network_scan.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize the database with required tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create hosts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                ipv6_address TEXT,
                mac_address TEXT,
                hostname TEXT,
                vendor TEXT,
                dns_name TEXT,
                mdns_name TEXT,
                smb_name TEXT,
                smb_domain TEXT,
                is_pingable BOOLEAN DEFAULT 0,
                os_detection TEXT,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                first_discovered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_active BOOLEAN DEFAULT 1,
                notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create ports table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER,
                port_number INTEGER,
                protocol TEXT DEFAULT 'tcp',
                state TEXT,
                service TEXT,
                version TEXT,
                banner TEXT,
                last_scanned TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (host_id) REFERENCES hosts (id),
                UNIQUE(host_id, port_number, protocol)
            )
        ''')
        
        # Create scan_history table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT,
                target_range TEXT,
                start_time TIMESTAMP,
                end_time TIMESTAMP,
                hosts_discovered INTEGER DEFAULT 0,
                ports_scanned INTEGER DEFAULT 0,
                status TEXT DEFAULT 'running'
            )
        ''')
        
        # Create network_segments table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS network_segments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network_cidr TEXT UNIQUE NOT NULL,
                description TEXT,
                last_scanned TIMESTAMP,
                total_hosts INTEGER DEFAULT 0,
                active_hosts INTEGER DEFAULT 0
            )
        ''')

        # Create host_profiles table for detailed profiling
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS host_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER UNIQUE,
                device_type TEXT,
                device_category TEXT,
                manufacturer TEXT,
                model TEXT,
                firmware_version TEXT,
                uptime_seconds INTEGER,
                response_time_ms REAL,
                security_score INTEGER DEFAULT 0,
                risk_level TEXT DEFAULT 'unknown',
                last_boot_time TIMESTAMP,
                timezone TEXT,
                geolocation TEXT,
                organization TEXT,
                tags TEXT,
                confidence_score REAL DEFAULT 0.0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (host_id) REFERENCES hosts (id)
            )
        ''')

        # Create host_history table for tracking changes
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS host_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER,
                event_type TEXT NOT NULL,
                event_description TEXT,
                old_value TEXT,
                new_value TEXT,
                field_changed TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                scan_id INTEGER,
                FOREIGN KEY (host_id) REFERENCES hosts (id)
            )
        ''')

        # Create network_services table for detailed service profiling
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS network_services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER,
                port_id INTEGER,
                service_name TEXT,
                service_version TEXT,
                service_banner TEXT,
                service_fingerprint TEXT,
                ssl_cert_info TEXT,
                vulnerability_score INTEGER DEFAULT 0,
                cve_list TEXT,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (host_id) REFERENCES hosts (id),
                FOREIGN KEY (port_id) REFERENCES ports (id)
            )
        ''')

        # Create host_metrics table for performance tracking
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS host_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                ping_time_ms REAL,
                packet_loss_percent REAL,
                jitter_ms REAL,
                bandwidth_estimate_mbps REAL,
                tcp_connection_time_ms REAL,
                dns_resolution_time_ms REAL,
                http_response_time_ms REAL,
                open_ports_count INTEGER,
                services_running INTEGER,
                FOREIGN KEY (host_id) REFERENCES hosts (id)
            )
        ''')

        # Create behavioral_patterns table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS behavioral_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER,
                pattern_type TEXT,
                pattern_description TEXT,
                frequency INTEGER DEFAULT 1,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                confidence REAL DEFAULT 0.0,
                anomaly_score REAL DEFAULT 0.0,
                FOREIGN KEY (host_id) REFERENCES hosts (id)
            )
        ''')

        # Create host_relationships table for network mapping
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS host_relationships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_host_id INTEGER,
                target_host_id INTEGER,
                relationship_type TEXT,
                protocol TEXT,
                port INTEGER,
                frequency INTEGER DEFAULT 1,
                data_volume_bytes INTEGER DEFAULT 0,
                first_observed TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_observed TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (source_host_id) REFERENCES hosts (id),
                FOREIGN KEY (target_host_id) REFERENCES hosts (id)
            )
        ''')

        conn.commit()
        conn.close()
    
    def add_or_update_host(self, host_data):
        """Add or update a host in the database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Check if host exists
        cursor.execute("SELECT id FROM hosts WHERE ip_address = ?", (host_data['ip_address'],))
        existing = cursor.fetchone()
        
        if existing:
            # Update existing host
            cursor.execute('''
                UPDATE hosts SET
                    ipv6_address = COALESCE(?, ipv6_address),
                    mac_address = COALESCE(?, mac_address),
                    hostname = COALESCE(?, hostname),
                    vendor = COALESCE(?, vendor),
                    dns_name = COALESCE(?, dns_name),
                    mdns_name = COALESCE(?, mdns_name),
                    smb_name = COALESCE(?, smb_name),
                    smb_domain = COALESCE(?, smb_domain),
                    is_pingable = ?,
                    os_detection = COALESCE(?, os_detection),
                    last_seen = CURRENT_TIMESTAMP,
                    is_active = 1,
                    updated_at = CURRENT_TIMESTAMP
                WHERE ip_address = ?
            ''', (
                host_data.get('ipv6_address'),
                host_data.get('mac_address'),
                host_data.get('hostname'),
                host_data.get('vendor'),
                host_data.get('dns_name'),
                host_data.get('mdns_name'),
                host_data.get('smb_name'),
                host_data.get('smb_domain'),
                host_data.get('is_pingable', False),
                host_data.get('os_detection'),
                host_data['ip_address']
            ))
            host_id = existing[0]
        else:
            # Insert new host
            cursor.execute('''
                INSERT INTO hosts (
                    ip_address, ipv6_address, mac_address, hostname, vendor,
                    dns_name, mdns_name, smb_name, smb_domain, is_pingable, os_detection
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                host_data['ip_address'],
                host_data.get('ipv6_address'),
                host_data.get('mac_address'),
                host_data.get('hostname'),
                host_data.get('vendor'),
                host_data.get('dns_name'),
                host_data.get('mdns_name'),
                host_data.get('smb_name'),
                host_data.get('smb_domain'),
                host_data.get('is_pingable', False),
                host_data.get('os_detection')
            ))
            host_id = cursor.lastrowid
        
        conn.commit()
        conn.close()
        return host_id
    
    def add_port_info(self, host_id, port_data):
        """Add or update port information for a host"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO ports (
                host_id, port_number, protocol, state, service, version, banner
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            host_id,
            port_data['port_number'],
            port_data.get('protocol', 'tcp'),
            port_data.get('state'),
            port_data.get('service'),
            port_data.get('version'),
            port_data.get('banner')
        ))
        
        conn.commit()
        conn.close()
    
    def get_all_hosts(self):
        """Get all hosts from the database"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT h.*, COUNT(p.id) as port_count
            FROM hosts h
            LEFT JOIN ports p ON h.id = p.host_id
            GROUP BY h.id
            ORDER BY h.ip_address
        ''')
        
        hosts = cursor.fetchall()
        conn.close()
        return [dict(host) for host in hosts]
    
    def get_host_by_ip(self, ip_address):
        """Get a host by its IP address"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM hosts WHERE ip_address = ?", (ip_address,))
        host = cursor.fetchone()
        conn.close()
        
        return dict(host) if host else None
    
    def get_host_details(self, host_id):
        """Get detailed information about a specific host"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Get host info
        cursor.execute("SELECT * FROM hosts WHERE id = ?", (host_id,))
        host = cursor.fetchone()
        
        if not host:
            conn.close()
            return None
        
        # Get port info
        cursor.execute('''
            SELECT * FROM ports 
            WHERE host_id = ? 
            ORDER BY port_number
        ''', (host_id,))
        ports = cursor.fetchall()
        
        conn.close()
        
        return {
            'host': dict(host),
            'ports': [dict(port) for port in ports]
        }
    
    def update_host_notes(self, host_id, notes):
        """Update notes for a specific host"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE hosts SET notes = ?, updated_at = CURRENT_TIMESTAMP 
            WHERE id = ?
        ''', (notes, host_id))
        
        conn.commit()
        conn.close()
    
    def update_host_vendor(self, ip_address, vendor):
        """Update vendor information for a specific host"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE hosts SET vendor = ?, updated_at = CURRENT_TIMESTAMP 
            WHERE ip_address = ?
        ''', (vendor, ip_address))
        
        conn.commit()
        conn.close()
    
    def remove_host(self, ip_address):
        """Remove a host and all associated data from the database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Get host ID first
        cursor.execute('SELECT id FROM hosts WHERE ip_address = ?', (ip_address,))
        result = cursor.fetchone()
        
        if result:
            host_id = result[0]
            
            # Remove associated port data
            cursor.execute('DELETE FROM ports WHERE host_id = ?', (host_id,))
            
            # Remove host
            cursor.execute('DELETE FROM hosts WHERE id = ?', (host_id,))
        
        conn.commit()
        conn.close()
    
    def start_scan_session(self, scan_type, target_range):
        """Start a new scan session"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO scan_history (scan_type, target_range, start_time)
            VALUES (?, ?, ?)
        ''', (scan_type, target_range, datetime.now()))
        
        scan_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return scan_id
    
    def end_scan_session(self, scan_id, hosts_discovered=0, ports_scanned=0):
        """End a scan session"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE scan_history SET 
                end_time = ?, 
                hosts_discovered = ?, 
                ports_scanned = ?,
                status = 'completed'
            WHERE id = ?
        ''', (datetime.now(), hosts_discovered, ports_scanned, scan_id))
        
        conn.commit()
        conn.close()

    # ==== HOST PROFILING METHODS ====
    
    def create_or_update_host_profile(self, host_id, profile_data):
        """Create or update detailed host profile"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Check if profile exists
        cursor.execute("SELECT id FROM host_profiles WHERE host_id = ?", (host_id,))
        existing = cursor.fetchone()
        
        if existing:
            # Update existing profile
            cursor.execute('''
                UPDATE host_profiles SET
                    device_type = COALESCE(?, device_type),
                    device_category = COALESCE(?, device_category),
                    manufacturer = COALESCE(?, manufacturer),
                    model = COALESCE(?, model),
                    firmware_version = COALESCE(?, firmware_version),
                    uptime_seconds = COALESCE(?, uptime_seconds),
                    response_time_ms = COALESCE(?, response_time_ms),
                    security_score = COALESCE(?, security_score),
                    risk_level = COALESCE(?, risk_level),
                    last_boot_time = COALESCE(?, last_boot_time),
                    timezone = COALESCE(?, timezone),
                    geolocation = COALESCE(?, geolocation),
                    organization = COALESCE(?, organization),
                    tags = COALESCE(?, tags),
                    confidence_score = COALESCE(?, confidence_score),
                    updated_at = CURRENT_TIMESTAMP
                WHERE host_id = ?
            ''', (
                profile_data.get('device_type'),
                profile_data.get('device_category'),
                profile_data.get('manufacturer'),
                profile_data.get('model'),
                profile_data.get('firmware_version'),
                profile_data.get('uptime_seconds'),
                profile_data.get('response_time_ms'),
                profile_data.get('security_score'),
                profile_data.get('risk_level'),
                profile_data.get('last_boot_time'),
                profile_data.get('timezone'),
                profile_data.get('geolocation'),
                profile_data.get('organization'),
                profile_data.get('tags'),
                profile_data.get('confidence_score'),
                host_id
            ))
        else:
            # Create new profile
            cursor.execute('''
                INSERT INTO host_profiles (
                    host_id, device_type, device_category, manufacturer, model,
                    firmware_version, uptime_seconds, response_time_ms, security_score,
                    risk_level, last_boot_time, timezone, geolocation, organization,
                    tags, confidence_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                host_id,
                profile_data.get('device_type'),
                profile_data.get('device_category'),
                profile_data.get('manufacturer'),
                profile_data.get('model'),
                profile_data.get('firmware_version'),
                profile_data.get('uptime_seconds'),
                profile_data.get('response_time_ms'),
                profile_data.get('security_score'),
                profile_data.get('risk_level'),
                profile_data.get('last_boot_time'),
                profile_data.get('timezone'),
                profile_data.get('geolocation'),
                profile_data.get('organization'),
                profile_data.get('tags'),
                profile_data.get('confidence_score')
            ))
        
        conn.commit()
        conn.close()

    def add_host_history_event(self, host_id, event_type, description, old_value=None, new_value=None, field_changed=None):
        """Record a host history event"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO host_history (
                host_id, event_type, event_description, old_value, new_value, field_changed
            ) VALUES (?, ?, ?, ?, ?, ?)
        ''', (host_id, event_type, description, old_value, new_value, field_changed))
        
        conn.commit()
        conn.close()

    def record_host_metrics(self, host_id, metrics_data):
        """Record performance metrics for a host"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO host_metrics (
                host_id, ping_time_ms, packet_loss_percent, jitter_ms,
                bandwidth_estimate_mbps, tcp_connection_time_ms, dns_resolution_time_ms,
                http_response_time_ms, open_ports_count, services_running
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            host_id,
            metrics_data.get('ping_time_ms'),
            metrics_data.get('packet_loss_percent'),
            metrics_data.get('jitter_ms'),
            metrics_data.get('bandwidth_estimate_mbps'),
            metrics_data.get('tcp_connection_time_ms'),
            metrics_data.get('dns_resolution_time_ms'),
            metrics_data.get('http_response_time_ms'),
            metrics_data.get('open_ports_count'),
            metrics_data.get('services_running')
        ))
        
        conn.commit()
        conn.close()

    def add_behavioral_pattern(self, host_id, pattern_type, description, confidence=0.0, anomaly_score=0.0):
        """Add or update a behavioral pattern for a host"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Check if pattern exists
        cursor.execute('''
            SELECT id, frequency FROM behavioral_patterns 
            WHERE host_id = ? AND pattern_type = ? AND pattern_description = ?
        ''', (host_id, pattern_type, description))
        
        existing = cursor.fetchone()
        
        if existing:
            # Update frequency and last seen
            cursor.execute('''
                UPDATE behavioral_patterns SET
                    frequency = frequency + 1,
                    last_seen = CURRENT_TIMESTAMP,
                    confidence = ?,
                    anomaly_score = ?
                WHERE id = ?
            ''', (confidence, anomaly_score, existing[0]))
        else:
            # Create new pattern
            cursor.execute('''
                INSERT INTO behavioral_patterns (
                    host_id, pattern_type, pattern_description, confidence, anomaly_score
                ) VALUES (?, ?, ?, ?, ?)
            ''', (host_id, pattern_type, description, confidence, anomaly_score))
        
        conn.commit()
        conn.close()

    def get_comprehensive_host_profile(self, host_id):
        """Get complete host profile with all related data"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Get basic host info
        cursor.execute("SELECT * FROM hosts WHERE id = ?", (host_id,))
        host = cursor.fetchone()
        
        if not host:
            conn.close()
            return None
        
        # Get detailed profile
        cursor.execute("SELECT * FROM host_profiles WHERE host_id = ?", (host_id,))
        profile = cursor.fetchone()
        
        # Get ports
        cursor.execute("SELECT * FROM ports WHERE host_id = ? ORDER BY port_number", (host_id,))
        ports = cursor.fetchall()
        
        # Get services
        cursor.execute("SELECT * FROM network_services WHERE host_id = ?", (host_id,))
        services = cursor.fetchall()
        
        # Get recent history (last 50 events)
        cursor.execute('''
            SELECT * FROM host_history WHERE host_id = ? 
            ORDER BY timestamp DESC LIMIT 50
        ''', (host_id,))
        history = cursor.fetchall()
        
        # Get recent metrics (last 24 hours)
        cursor.execute('''
            SELECT * FROM host_metrics WHERE host_id = ? 
            AND timestamp >= datetime('now', '-24 hours')
            ORDER BY timestamp DESC
        ''', (host_id,))
        metrics = cursor.fetchall()
        
        # Get behavioral patterns
        cursor.execute('''
            SELECT * FROM behavioral_patterns WHERE host_id = ?
            ORDER BY frequency DESC, last_seen DESC
        ''', (host_id,))
        patterns = cursor.fetchall()
        
        # Get relationships
        cursor.execute('''
            SELECT hr.*, h.ip_address as target_ip, h.hostname as target_hostname
            FROM host_relationships hr
            JOIN hosts h ON hr.target_host_id = h.id
            WHERE hr.source_host_id = ?
            ORDER BY hr.frequency DESC
        ''', (host_id,))
        relationships = cursor.fetchall()
        
        conn.close()
        
        return {
            'host': dict(host),
            'profile': dict(profile) if profile else None,
            'ports': [dict(port) for port in ports],
            'services': [dict(service) for service in services],
            'history': [dict(event) for event in history],
            'metrics': [dict(metric) for metric in metrics],
            'patterns': [dict(pattern) for pattern in patterns],
            'relationships': [dict(rel) for rel in relationships]
        }

    def get_host_history_timeline(self, host_id, days=30):
        """Get host history timeline for the last N days"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM host_history 
            WHERE host_id = ? AND timestamp >= datetime('now', '-{} days')
            ORDER BY timestamp DESC
        '''.format(days), (host_id,))
        
        events = cursor.fetchall()
        conn.close()
        
        return [dict(event) for event in events]

    def get_host_performance_stats(self, host_id, hours=24):
        """Get performance statistics for a host"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT 
                AVG(ping_time_ms) as avg_ping,
                MIN(ping_time_ms) as min_ping,
                MAX(ping_time_ms) as max_ping,
                AVG(packet_loss_percent) as avg_packet_loss,
                AVG(jitter_ms) as avg_jitter,
                COUNT(*) as measurement_count
            FROM host_metrics 
            WHERE host_id = ? AND timestamp >= datetime('now', '-{} hours')
        '''.format(hours), (host_id,))
        
        stats = cursor.fetchone()
        conn.close()
        
        return dict(stats) if stats else None

    def update_host_status(self, host_id, is_online, timestamp):
        """Update host online status"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Update last_seen and is_pingable status
        cursor.execute('''
            UPDATE hosts 
            SET is_pingable = ?, last_seen = ?, updated_at = ?
            WHERE id = ?
        ''', (is_online, timestamp, timestamp, host_id))
        
        conn.commit()
        conn.close()
