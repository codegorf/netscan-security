from flask import Flask, render_template, request, jsonify, redirect, url_for
from flask_socketio import SocketIO
from database import DatabaseManager
from scanner import NetworkScanner
from security_dashboard import SecurityDashboard
from host_profiler import HostProfiler
from host_monitor import HostMonitor
import threading
import json
from datetime import datetime
import ipaddress

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here'  # Change this in production
socketio = SocketIO(app, cors_allowed_origins="*")

db_manager = DatabaseManager()
scanner = NetworkScanner(db_manager)
profiler = HostProfiler(db_manager)

# Initialize Security Dashboard
security_dashboard = SecurityDashboard(app, socketio, db_manager)

# Initialize Host Monitor
host_monitor = HostMonitor(socketio, db_manager.db_path)

# Global variables for scan progress
scan_progress = {
    'running': False,
    'current_ip': '',
    'progress': 0,
    'total': 0,
    'discovered': 0
}

@app.route('/')
def index():
    """Main dashboard"""
    hosts = db_manager.get_all_hosts()
    active_hosts = len([h for h in hosts if h['is_active']])
    total_hosts = len(hosts)
    
    # Get recent activity
    recent_scans = []  # You can implement this in the database
    
    return render_template('index.html', 
                         hosts=hosts, 
                         active_hosts=active_hosts,
                         total_hosts=total_hosts,
                         recent_scans=recent_scans)

@app.route('/hosts')
def hosts():
    """Hosts listing page"""
    hosts = db_manager.get_all_hosts()

    # Load user-configurable suspicious OUI prefixes (one per line, format XX:XX:XX)
    suspicious_ouis = set()
    try:
        with open('suspicious_ouis.txt', 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                suspicious_ouis.add(line.upper())
    except FileNotFoundError:
        # No blacklist file yet; that's fine
        suspicious_ouis = set()
    except Exception:
        app.logger.exception('Failed to load suspicious_ouis.txt')

    # Count occurrences of each MAC prefix (first 3 octets) to detect duplicates across IPs
    mac_counts = {}
    for h in hosts:
        mac = h.get('mac_address')
        if mac:
            prefix = mac.replace('-', ':').replace('.', ':').upper()[:8]
            mac_counts[prefix] = mac_counts.get(prefix, 0) + 1

    # Compute MAC flags (locally administered, multicast) per prefix
    mac_flags = {}
    for h in hosts:
        mac = h.get('mac_address')
        if not mac:
            continue
        mac_norm = mac.replace('-', ':').replace('.', ':').upper()
        parts = mac_norm.split(':')
        if len(parts) >= 1:
            try:
                first_octet = parts[0]
                val = int(first_octet, 16)
                is_laa = bool(val & 0x02)  # Locally administered bit
                is_multicast = bool(val & 0x01)  # Multicast bit
                prefix = ':'.join(parts[:3])
                mac_flags[prefix] = {
                    'laa': is_laa,
                    'multicast': is_multicast
                }
            except Exception:
                app.logger.exception('Failed to compute mac flags for %s', mac)

    return render_template('hosts.html', hosts=hosts, suspicious_ouis=suspicious_ouis, mac_counts=mac_counts, mac_flags=mac_flags)

@app.route('/host/<int:host_id>')
def host_detail(host_id):
    """Host detail page with comprehensive profiling"""
    host_details = db_manager.get_comprehensive_host_profile(host_id)
    if not host_details:
        return "Host not found", 404
    
    return render_template('host_detail.html', 
                         host_data=host_details)

@app.route('/scan')
def scan_page():
    """Scan configuration page"""
    return render_template('scan.html')

@app.route('/api/scan/start', methods=['POST'])
def start_scan():
    """Start a network scan"""
    global scan_progress
    
    if scan_progress['running']:
        return jsonify({'error': 'Scan already running'}), 400
    
    data = request.get_json()
    networks = data.get('networks', ['192.168.0.1-255', '192.168.1.1-255'])
    deep_scan = data.get('deep_scan', False)
    
    scan_progress = {
        'running': True,
        'current_ip': '',
        'progress': 0,
        'total': 0,
        'discovered': 0
    }
    
    def progress_callback(current, total, ip):
        scan_progress['current_ip'] = ip
        scan_progress['progress'] = current
        scan_progress['total'] = total
    
    def run_scan():
        try:
            discovered = scanner.scan_multiple_networks(networks, deep_scan, progress_callback)
            scan_progress['discovered'] = len(discovered)
            scan_progress['running'] = False
            scan_progress['current_ip'] = 'Completed'
        except Exception as e:
            scan_progress['running'] = False
            scan_progress['current_ip'] = f'Error: {str(e)}'
    
    thread = threading.Thread(target=run_scan)
    thread.daemon = True
    thread.start()
    
    return jsonify({'status': 'started'})

@app.route('/api/scan/progress')
def scan_progress_api():
    """Get scan progress"""
    return jsonify(scan_progress)

@app.route('/api/live-scan', methods=['POST'])
def live_scan_api():
    """Perform a live network scan (robust, limited per-network hosts).
    This implementation keeps error handling simple and ensures all try/except
    blocks are properly balanced to avoid SyntaxError issues.
    """
    try:
        data = request.get_json() or {}
        networks = data.get('networks', ['192.168.0.1-255'])
        if not isinstance(networks, list):
            networks = [networks]

        discovered = []
        new_hosts = []

        for network in networks:
            network = str(network).strip()
            ips_to_scan = []

            # Range format: 192.168.0.1-255
            if '-' in network:
                try:
                    start_ip, end_ip = network.split('-', 1)
                    base_ip = '.'.join(start_ip.split('.')[:-1])
                    start_host = int(start_ip.split('.')[-1])
                    end_host = int(end_ip)
                    for host_num in range(start_host, min(end_host + 1, start_host + 20)):
                        ips_to_scan.append(f"{base_ip}.{host_num}")
                except Exception:
                    app.logger.warning('Invalid range provided for live-scan: %s', network)
                    continue

            # CIDR format
            elif '/' in network:
                try:
                    net = ipaddress.ip_network(network, strict=False)
                    for i, ip in enumerate(net.hosts()):
                        if i >= 20:
                            break
                        ips_to_scan.append(str(ip))
                except Exception:
                    app.logger.warning('Invalid CIDR provided for live-scan: %s', network)
                    continue

            else:
                ips_to_scan.append(network)

            for ip in ips_to_scan:
                try:
                    ping_ok = False
                    try:
                        ping_ok = scanner.ping_host(ip)
                    except Exception:
                        app.logger.exception('ping_host exception for %s', ip)
                        ping_ok = False

                    if not ping_ok:
                        continue

                    try:
                        hostname = scanner.get_hostname(ip) or 'Unknown'
                    except Exception:
                        app.logger.exception('get_hostname exception for %s', ip)
                        hostname = 'Unknown'

                    host_result = {
                        'ip_address': ip,
                        'hostname': hostname,
                        'is_pingable': True,
                        'last_seen': datetime.now().isoformat()
                    }

                    discovered.append(host_result)

                    existing_host = None
                    try:
                        existing_host = db_manager.get_host_by_ip(ip)
                    except Exception:
                        app.logger.exception('Database error when checking host by IP %s', ip)
                        existing_host = None

                    if not existing_host:
                        # Store new host in database
                        try:
                            host_data = {
                                'ip_address': ip,
                                'hostname': hostname,
                                'mac_address': None,
                                'is_pingable': True
                            }
                            db_manager.add_or_update_host(host_data)
                            new_hosts.append(host_result)

                            # Emit real-time update via SocketIO
                            try:
                                socketio.emit('host_discovered', host_result)
                            except Exception:
                                app.logger.exception('SocketIO emit failed for host_discovered %s', ip)
                        except Exception:
                            app.logger.exception('Failed to add new host to DB: %s', ip)
                    else:
                        # Update existing host
                        try:
                            host_data = {
                                'ip_address': ip,
                                'hostname': hostname or existing_host.get('hostname'),
                                'is_pingable': True
                            }
                            db_manager.add_or_update_host(host_data)
                        except Exception:
                            app.logger.exception('Failed to update existing host in DB: %s', ip)

                except Exception:
                    app.logger.exception('Error scanning IP %s', ip)

        # After scanning
        try:
            hosts_after = db_manager.get_all_hosts()
            after_count = len(hosts_after)
        except Exception:
            app.logger.exception('Failed to read hosts after scan')
            after_count = 0

        response_data = {
            'status': 'Active' if discovered or new_hosts else 'Idle',
            'total_hosts': after_count,
            'new_hosts': new_hosts,
            'discovered_this_scan': len(discovered),
            'timestamp': datetime.now().isoformat()
        }

        try:
            socketio.emit('scan_update', response_data)
        except Exception:
            app.logger.exception('SocketIO emit failed for scan_update')

        return jsonify(response_data)

    except Exception as e:
        app.logger.exception('Live scan failed')
        return jsonify({'error': str(e), 'status': 'Error'}), 500

@app.route('/api/scan/stop', methods=['POST'])
def stop_scan():
    """Stop current scan"""
    global scan_progress
    scan_progress['running'] = False
    return jsonify({'status': 'stopped'})

@app.route('/api/host/<int:host_id>/notes', methods=['POST'])
def update_host_notes(host_id):
    """Update notes for a host"""
    try:
        data = request.get_json()
        notes = data.get('notes', '')
        
        db_manager.update_host_notes(host_id, notes)
        return jsonify({'success': True, 'message': 'Notes updated successfully'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/host/<int:host_id>/rescan', methods=['POST'])
def rescan_host(host_id):
    """Rescan a specific host"""
    host_details = db_manager.get_host_details(host_id)
    if not host_details:
        return jsonify({'error': 'Host not found'}), 404
    
    ip = host_details['host']['ip_address']
    
    # Rescan the host
    discovered = scanner.scan_network_range(ip, deep_scan=True)
    
    return jsonify({'status': 'rescanned', 'discovered': len(discovered)})

@app.route('/api/hosts')
def api_hosts():
    """API endpoint for hosts data"""
    hosts = db_manager.get_all_hosts()
    return jsonify(hosts)

@app.route('/api/stats')
def api_stats():
    """API endpoint for dashboard stats"""
    hosts = db_manager.get_all_hosts()
    
    stats = {
        'total_hosts': len(hosts),
        'active_hosts': len([h for h in hosts if h['is_active']]),
        'pingable_hosts': len([h for h in hosts if h['is_pingable']]),
        'hosts_with_ports': len([h for h in hosts if h['port_count'] > 0]),
        'unique_vendors': len(set(h['vendor'] for h in hosts if h['vendor'] and h['vendor'] != 'Unknown')),
        'operating_systems': {}
    }
    
    # Count operating systems
    for host in hosts:
        os = host.get('os_detection', 'Unknown')
        stats['operating_systems'][os] = stats['operating_systems'].get(os, 0) + 1
    
    return jsonify(stats)

@app.route('/api/host/<int:host_id>/profile', methods=['POST'])
def profile_host_comprehensive(host_id):
    """Perform comprehensive profiling of a specific host"""
    host = db_manager.get_host_by_ip(None)  # We need to get host by ID
    
    # Get host details first
    conn = db_manager.db_path
    import sqlite3
    conn = sqlite3.connect(db_manager.db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT ip_address FROM hosts WHERE id = ?", (host_id,))
    result = cursor.fetchone()
    conn.close()
    
    if not result:
        return jsonify({'error': 'Host not found'}), 404
    
    ip_address = result['ip_address']
    
    # Start profiling in background
    def run_profiling():
        try:
            profile_result = profiler.profile_host_comprehensive(ip_address)
            socketio.emit('profiling_complete', {
                'host_id': host_id,
                'ip_address': ip_address,
                'success': profile_result is not None,
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            socketio.emit('profiling_error', {
                'host_id': host_id,
                'ip_address': ip_address,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            })
    
    thread = threading.Thread(target=run_profiling)
    thread.daemon = True
    thread.start()
    
    return jsonify({'status': 'profiling_started', 'host_id': host_id})

@app.route('/api/host/<int:host_id>/comprehensive')
def get_comprehensive_profile(host_id):
    """Get comprehensive host profile with all data"""
    profile = db_manager.get_comprehensive_host_profile(host_id)
    if not profile:
        return jsonify({'error': 'Host not found'}), 404
    
    return jsonify(profile)

@app.route('/api/host/<int:host_id>/history')
def get_host_history(host_id):
    """Get host history timeline"""
    days = request.args.get('days', 30, type=int)
    history = db_manager.get_host_history_timeline(host_id, days)
    return jsonify(history)

@app.route('/api/host/<int:host_id>/performance')
def get_host_performance(host_id):
    """Get host performance statistics"""
    hours = request.args.get('hours', 24, type=int)
    stats = db_manager.get_host_performance_stats(host_id, hours)
    return jsonify(stats or {})

@app.route('/api/network/auto-profile', methods=['POST'])
def auto_profile_network():
    """Automatically profile all active hosts in the network"""
    data = request.get_json()
    target_count = data.get('max_hosts', 10)  # Limit for performance
    
    # Get active hosts
    hosts = db_manager.get_all_hosts()
    active_hosts = [h for h in hosts if h['is_active']][:target_count]
    
    def run_mass_profiling():
        for host in active_hosts:
            try:
                ip_address = host['ip_address']
                print(f"🔍 Auto-profiling {ip_address}")
                
                profile_result = profiler.profile_host_comprehensive(ip_address)
                
                socketio.emit('auto_profile_progress', {
                    'completed': active_hosts.index(host) + 1,
                    'total': len(active_hosts),
                    'current_host': ip_address,
                    'success': profile_result is not None
                })
                
            except Exception as e:
                print(f"❌ Error auto-profiling {host['ip_address']}: {e}")
                socketio.emit('auto_profile_error', {
                    'host': host['ip_address'],
                    'error': str(e)
                })
        
        socketio.emit('auto_profile_complete', {
            'total_hosts': len(active_hosts),
            'timestamp': datetime.now().isoformat()
        })
    
    thread = threading.Thread(target=run_mass_profiling)
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'status': 'auto_profiling_started',
        'target_hosts': len(active_hosts)
    })

# Host Status Monitoring API endpoints
@app.route('/api/host/<int:host_id>/status')
def get_host_status(host_id):
    """Get current status of a specific host"""
    status = host_monitor.get_host_status(host_id)
    if status:
        return jsonify(status)
    else:
        return jsonify({'error': 'Host not found or not monitored'}), 404

@app.route('/api/hosts/status')
def get_all_host_status():
    """Get current status of all monitored hosts"""
    return jsonify(host_monitor.get_all_status())

@app.route('/api/host/<int:host_id>/ping', methods=['POST'])
def force_ping_host(host_id):
    """Force an immediate ping check for a host"""
    success = host_monitor.force_check_host(host_id)
    if success:
        return jsonify({'status': 'ping_initiated'})
    else:
        return jsonify({'error': 'Failed to ping host'}), 400

@socketio.on('request_host_status')
def handle_status_request(data):
    """Handle WebSocket request for host status"""
    host_id = data.get('host_id')
    if host_id:
        status = host_monitor.get_host_status(host_id)
        socketio.emit('host_status_update', {
            'host_id': host_id,
            'status': status
        })
    else:
        # Send all host statuses
        all_status = host_monitor.get_all_status()
        socketio.emit('all_hosts_status', all_status)

if __name__ == '__main__':
    try:
        print("🛡️  Starting Network Security Monitor...")
        print("📊 Dashboard: http://localhost:8080")
        print("🔒 Security Monitor: http://localhost:8080/security")
        
        # Start host monitoring
        print("🔍 Starting real-time host monitoring...")
        host_monitor.start_monitoring()
        
        socketio.run(app, debug=False, host='0.0.0.0', port=8080, allow_unsafe_werkzeug=True)
    except KeyboardInterrupt:
        print("\n🛑 Shutting down...")
        host_monitor.stop_monitoring()
        security_dashboard.shutdown()
    except Exception as e:
        print(f"❌ Error starting server: {e}")
        security_dashboard.shutdown()
