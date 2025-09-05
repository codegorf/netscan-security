# 🛡️ Network Security Monitor

## Advanced Cybersecurity Features Documentation

Your network scanning tool has been enhanced with comprehensive cybersecurity monitoring capabilities to detect and alert on various network threats and anomalies.

## 🔍 Core Security Features

### 1. **Host Movement Tracking**
- **Purpose**: Detect when devices move between networks or change IP addresses
- **Detection**: Monitors MAC addresses across different IP addresses and network segments
- **Alerts**: 
  - LOW severity for same-network IP changes
  - MEDIUM severity for cross-network movements
- **Use Cases**: 
  - Detect DHCP issues
  - Identify mobile devices roaming
  - Spot potential IP hijacking

### 2. **ARP Spoofing Detection**
- **Purpose**: Identify potential Man-in-the-Middle (MITM) attacks
- **Detection**: 
  - Multiple MAC addresses for same IP
  - Rapid MAC address changes for critical IPs (gateway, DNS servers)
- **Alerts**: HIGH to CRITICAL severity
- **Protection**: Helps detect ARP poisoning attacks commonly used in MITM scenarios

### 3. **Suspicious MAC Address Analysis**
- **Purpose**: Identify potentially spoofed or suspicious network interfaces
- **Detection**:
  - Locally administered MAC addresses (2nd bit set)
  - Sequential or patterned MAC addresses
  - Common virtualization/spoofing patterns
- **Alerts**: MEDIUM severity
- **Indicators**: Devices attempting to hide their true identity

### 4. **New Device Detection**
- **Purpose**: Monitor for unauthorized devices joining the network
- **Detection**: First-time MAC addresses appearing on network
- **Alerts**: LOW severity (informational)
- **Benefits**: Track network inventory and spot rogue devices

### 5. **Real-time Network Change Monitoring**
- **Purpose**: Continuous surveillance of network state changes
- **Monitoring**: 
  - ARP table changes every 30 seconds
  - Host connectivity status
  - Network topology changes
- **Logging**: Comprehensive historical data for forensic analysis

## 🚨 Alert Severity Levels

| Severity | Description | Examples |
|----------|-------------|----------|
| **CRITICAL** | Immediate security threat requiring action | Rapid MAC changes on gateway, Multiple ARP entries for critical servers |
| **HIGH** | Significant security concern | ARP spoofing detected, Suspicious traffic patterns |
| **MEDIUM** | Moderate security event | Host network movement, Locally administered MACs |
| **LOW** | Informational security event | New device detection, Minor configuration changes |

## 📊 Security Dashboard Features

### Real-time Monitoring Interface
- **Live Updates**: WebSocket-based real-time event streaming
- **Event Timeline**: Chronological view of all security events
- **Severity Filtering**: Filter events by severity level
- **Host Movement Tracking**: Visual representation of device movements
- **Network Statistics**: Comprehensive security metrics

### Security Event Management
- **Event Resolution**: Mark events as resolved/investigated
- **Historical Analysis**: 7-day event history with search capabilities
- **Export Capabilities**: JSON export for external SIEM integration
- **Notification System**: Real-time browser notifications for critical events

## 🔔 Notification Systems

### 1. **Email Notifications**
- **Setup**: Configure SMTP settings in security dashboard
- **Triggers**: HIGH and CRITICAL severity events
- **Content**: Detailed event information with remediation suggestions
- **Recipients**: Support for multiple email addresses

### 2. **Webhook Integration**
- **Purpose**: Integration with external security platforms (Slack, Teams, SIEM)
- **Format**: JSON payloads with full event details
- **Reliability**: Automatic retry logic for failed deliveries
- **Customization**: Configurable payload format

### 3. **Web Browser Notifications**
- **Real-time**: Instant notifications in the security dashboard
- **Persistent**: Toast notifications for all severity levels
- **Sound**: Optional audio alerts for critical events

## 🛠️ Configuration Options

### Security Settings (Web Interface)
```
Navigation: Security Dashboard → Settings (Gear Icon)
```

- **Email Notifications**: Enable/disable email alerts
- **Email Recipients**: Comma-separated list of email addresses
- **Webhook URL**: External webhook endpoint for integrations
- **Alert Levels**: Select which severity levels trigger notifications
- **Monitoring Intervals**: Adjust scanning frequency (default: 30 seconds)

### Advanced Configuration (Command Line)
```bash
# Start with custom monitoring interval
python app.py --monitor-interval 15

# Enable debug logging
python app.py --debug-security

# Custom database location
python app.py --db-path /custom/path/network_scan.db
```

## 🔒 Cybersecurity Use Cases

### 1. **MITM Attack Detection**
- **Scenario**: Attacker performs ARP spoofing to intercept traffic
- **Detection**: Multiple MAC addresses for gateway IP detected
- **Alert**: "ARP_SPOOFING_DETECTED - HIGH severity"
- **Response**: Investigate network segments, check for rogue devices

### 2. **Rogue Access Point Detection**
- **Scenario**: Unauthorized wireless access point connected to network
- **Detection**: New device with suspicious MAC pattern
- **Alert**: "NEW_DEVICE_DETECTED + SUSPICIOUS_MAC"
- **Response**: Physical inspection, MAC address vendor lookup

### 3. **Device Impersonation**
- **Scenario**: Attacker clones legitimate device MAC address
- **Detection**: Rapid MAC changes or duplicate MAC addresses
- **Alert**: "RAPID_MAC_CHANGE - CRITICAL severity"
- **Response**: Immediate network isolation, forensic analysis

### 4. **Network Reconnaissance**
- **Scenario**: Attacker scanning network with spoofed identity
- **Detection**: Sequential MAC addresses or VM fingerprints
- **Alert**: "SUSPICIOUS_MAC - MEDIUM severity"
- **Response**: Enhanced monitoring, traffic analysis

### 5. **Lateral Movement Detection**
- **Scenario**: Compromised device moving between network segments
- **Detection**: Host movement across security boundaries
- **Alert**: "HOST_MOVEMENT - MEDIUM to HIGH severity"
- **Response**: Segment isolation, endpoint analysis

## 📈 Security Metrics & KPIs

### Dashboard Metrics
- **Total Security Events (24h)**: Overall security activity level
- **Critical/High Events**: Immediate attention required
- **Host Movements**: Network mobility tracking
- **Known vs Unknown Devices**: Network inventory status
- **Vendor Distribution**: Device manufacturer analysis

### Historical Analytics
- **Event Trends**: Weekly/monthly security event patterns
- **Top Event Types**: Most common security issues
- **Network Segment Analysis**: Security by network zone
- **Response Times**: Average time to event resolution

## 🔧 Integration Examples

### 1. **Slack Webhook Integration**
```json
{
  "webhook_url": "https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK",
  "alert_levels": ["HIGH", "CRITICAL"]
}
```

### 2. **SIEM Integration (Splunk, ELK)**
```bash
# Export security events as JSON
curl http://localhost:8080/security/api/events?limit=1000 > security_events.json

# Real-time streaming via webhook
curl -X POST http://localhost:8080/security/api/settings \
  -H "Content-Type: application/json" \
  -d '{"webhook_url": "https://your-siem.com/api/events"}'
```

### 3. **Email Configuration (Gmail)**
```python
# In security dashboard settings
smtp_server: smtp.gmail.com
smtp_port: 587
username: your-security-email@gmail.com
password: your-app-specific-password
recipients: admin@company.com, security@company.com
```

## 🚀 Getting Started

### 1. **Access Security Dashboard**
```
http://localhost:8080/security
```

### 2. **Configure Notifications**
1. Click the Settings (⚙️) icon in the security dashboard
2. Enable email/webhook notifications
3. Configure recipient addresses and alert levels
4. Save settings

### 3. **Monitor Events**
- Review the real-time event feed
- Filter by severity level
- Investigate and resolve security events
- Export data for external analysis

### 4. **Test Security Detection**
```bash
# Run security monitoring test
python test_security.py

# Generate test events to verify alerting
python -c "from security_monitor import *; # Your test code here"
```

## 📚 Best Practices

### 1. **Regular Monitoring**
- Check security dashboard daily
- Review weekly security reports
- Investigate all HIGH/CRITICAL events within 1 hour
- Maintain updated vendor database

### 2. **Baseline Establishment**
- Run initial network scan to establish device inventory
- Document known device movements (mobile devices, laptops)
- Whitelist legitimate administrative tools
- Set appropriate alert thresholds

### 3. **Incident Response**
- Develop escalation procedures for different severity levels
- Maintain contact information for network administrators
- Document investigation procedures
- Regular security drill exercises

### 4. **Network Segmentation**
- Monitor cross-segment device movements carefully
- Implement appropriate access controls
- Use VLANs to isolate sensitive devices
- Regular access control audits

## 🔍 Troubleshooting

### Common Issues

1. **No ARP Data**
   - Ensure script runs with appropriate permissions
   - Check if `arp` command is available in PATH
   - Verify network interfaces are active

2. **False Positives**
   - Adjust MAC change detection threshold
   - Whitelist known mobile devices
   - Configure DHCP lease time considerations

3. **Missed Events**
   - Reduce monitoring interval for critical networks
   - Check database storage capacity
   - Verify network connectivity to all segments

### Debug Commands
```bash
# Check security event logs
tail -f security_monitor.log

# Verify database contents
python -c "from database import *; db = DatabaseManager(); print(db.get_all_hosts())"

# Test ARP detection manually
python -c "from security_monitor import *; sm = NetworkSecurityMonitor(DatabaseManager()); sm.detect_arp_spoofing()"
```

---

## 🎯 Summary

Your network scanner now includes enterprise-grade security monitoring capabilities that can detect:

- **Man-in-the-Middle attacks** via ARP spoofing detection
- **Rogue devices** through new device monitoring
- **Device impersonation** via MAC address analysis  
- **Lateral movement** through host tracking
- **Network reconnaissance** via suspicious pattern detection

The system provides real-time alerting, comprehensive logging, and integration capabilities to enhance your network security posture significantly.

**Access your security dashboard at: http://localhost:8080/security** 🚀
