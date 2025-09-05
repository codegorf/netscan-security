#!/usr/bin/env python3
"""
Real-time Host Monitoring Service
Continuously monitors host availability and pushes status updates via WebSocket
"""

import time
import threading
import logging
import subprocess
import platform
from datetime import datetime
from typing import Dict, List, Optional
from database import DatabaseManager

class HostMonitor:
    def __init__(self, socketio, db_path='network_scan.db'):
        """Initialize the host monitor"""
        self.socketio = socketio
        self.db = DatabaseManager()
        self.monitoring = False
        self.monitor_thread = None
        self.ping_interval = 30  # Ping every 30 seconds
        self.host_status = {}  # Cache of current host status
        
        # Configure logging
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger('host_monitor')
        
    def start_monitoring(self):
        """Start the continuous monitoring process"""
        if self.monitoring:
            return
            
        self.monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        self.logger.info("🔍 Host monitoring started")
        
    def stop_monitoring(self):
        """Stop the monitoring process"""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        self.logger.info("⏹️ Host monitoring stopped")
        
    def _monitor_loop(self):
        """Main monitoring loop"""
        while self.monitoring:
            try:
                hosts = self._get_monitored_hosts()
                if not hosts:
                    time.sleep(self.ping_interval)
                    continue
                    
                self.logger.info(f"🔍 Monitoring {len(hosts)} hosts...")
                
                # Monitor hosts in parallel using threads
                threads = []
                for host in hosts:
                    thread = threading.Thread(
                        target=self._check_host_status, 
                        args=(host,), 
                        daemon=True
                    )
                    threads.append(thread)
                    thread.start()
                
                # Wait for all ping checks to complete
                for thread in threads:
                    thread.join(timeout=10)
                    
            except Exception as e:
                self.logger.error(f"Error in monitoring loop: {e}")
                
            # Wait before next monitoring cycle
            time.sleep(self.ping_interval)
            
    def _get_monitored_hosts(self) -> List[Dict]:
        """Get list of hosts to monitor"""
        try:
            hosts = self.db.get_all_hosts()
            # Only monitor hosts that have been seen recently (last 7 days)
            active_hosts = []
            for host in hosts:
                if host.get('last_seen'):
                    # Add all hosts for now, can add time filtering later
                    active_hosts.append(host)
            return active_hosts[:50]  # Limit to 50 hosts for performance
        except Exception as e:
            self.logger.error(f"Error getting hosts to monitor: {e}")
            return []
            
    def _check_host_status(self, host: Dict):
        """Check individual host status and update if changed"""
        host_id = host['id']
        ip_address = host['ip_address']
        
        try:
            # Perform ping check
            is_online = self._ping_host(ip_address)
            current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            # Get previous status
            previous_status = self.host_status.get(host_id, {})
            previous_online = previous_status.get('is_online')
            
            # Update cache
            self.host_status[host_id] = {
                'is_online': is_online,
                'last_checked': current_time,
                'ip_address': ip_address,
                'hostname': host.get('hostname', '')
            }
            
            # Update database if status changed
            if previous_online != is_online:
                self._update_host_status_in_db(host_id, is_online, current_time)
                
                # Emit status change via WebSocket
                self._emit_status_change(host_id, ip_address, is_online, current_time)
                
                status_text = "🟢 ONLINE" if is_online else "🔴 OFFLINE"
                self.logger.info(f"{status_text}: {ip_address} ({host.get('hostname', 'Unknown')})")
                
        except Exception as e:
            self.logger.error(f"Error checking host {ip_address}: {e}")
            
    def _ping_host(self, ip_address: str, timeout: int = 3) -> bool:
        """Ping a host to check if it's online"""
        try:
            # Determine ping command based on OS
            if platform.system().lower() == "windows":
                cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip_address]
            else:
                cmd = ["ping", "-c", "1", "-W", str(timeout), ip_address]
            
            # Execute ping with timeout
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=timeout + 2
            )
            
            return result.returncode == 0
            
        except subprocess.TimeoutExpired:
            return False
        except Exception as e:
            self.logger.error(f"Ping error for {ip_address}: {e}")
            return False
            
    def _update_host_status_in_db(self, host_id: int, is_online: bool, timestamp: str):
        """Update host status in database"""
        try:
            self.db.update_host_status(host_id, is_online, timestamp)
            
            # Add to host history
            event_type = "host_online" if is_online else "host_offline"
            event_desc = f"Host went {'online' if is_online else 'offline'}"
            self.db.add_host_history_event(host_id, event_type, event_desc)
            
        except Exception as e:
            self.logger.error(f"Error updating host status in DB: {e}")
            
    def _emit_status_change(self, host_id: int, ip_address: str, is_online: bool, timestamp: str):
        """Emit status change via WebSocket"""
        try:
            self.socketio.emit('host_status_change', {
                'host_id': host_id,
                'ip_address': ip_address,
                'is_online': is_online,
                'timestamp': timestamp,
                'status_text': 'Online' if is_online else 'Offline'
            }, namespace='/')
            
        except Exception as e:
            self.logger.error(f"Error emitting status change: {e}")
            
    def get_host_status(self, host_id: int) -> Optional[Dict]:
        """Get current cached status for a host"""
        return self.host_status.get(host_id)
        
    def get_all_status(self) -> Dict:
        """Get status for all monitored hosts"""
        return self.host_status.copy()
        
    def force_check_host(self, host_id: int) -> bool:
        """Force immediate check of a specific host"""
        try:
            hosts = self.db.get_all_hosts()
            target_host = None
            
            for host in hosts:
                if host['id'] == host_id:
                    target_host = host
                    break
                    
            if not target_host:
                return False
                
            # Check status immediately
            self._check_host_status(target_host)
            return True
            
        except Exception as e:
            self.logger.error(f"Error force checking host {host_id}: {e}")
            return False
