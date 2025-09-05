# Changelog

All notable changes to NetScan Security will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-09-05

### Added
- **Core Network Scanner**
  - Multi-range network scanning (CIDR, IP ranges, single IPs)
  - Host discovery with ping and ARP detection
  - MAC address vendor identification with OUI database
  - Hostname resolution (DNS, mDNS, SMB)
  - OS detection and device fingerprinting

- **Security Monitoring Dashboard**
  - Real-time security event monitoring
  - Suspicious MAC address pattern detection
  - Hacker MAC pattern database (DE:AD:BE:EF, 13:37, etc.)
  - WiFi Pineapple and penetration testing tool detection
  - Risk scoring and threat assessment
  - Security recommendations engine

- **Web Interface**
  - Modern dark theme with responsive design
  - Interactive host management with detailed profiles
  - Live security dashboard with real-time updates
  - Host notes and documentation system
  - Clickable MAC addresses with lookup integration
  - Export capabilities (CSV format)

- **Advanced Features**
  - SQLite database with comprehensive host tracking
  - Real-time SocketIO updates
  - Background host monitoring
  - API endpoints for integration
  - Shell aliases for quick access
  - Configurable scan profiles

- **Threat Intelligence**
  - Suspicious MAC pattern detection engine
  - Duplicate MAC address identification (spoofing detection)
  - Locally administered address flagging
  - Port scan anomaly detection
  - Behavioral pattern analysis

- **User Experience**
  - Quick start scripts (run.sh, start_scanner.sh)
  - Professional installation process
  - Comprehensive error handling
  - Loading animations and user feedback
  - Toast notifications for actions

### Security Features
- Detection of 50+ suspicious MAC address patterns
- Hacker tool identification (Kali Linux, WiFi Pineapple, etc.)
- MAC spoofing and cloning detection
- Sequential and repeating pattern detection
- Real-time threat alerting with severity levels

### Documentation
- Comprehensive README with features and installation
- MIT License with security disclaimer
- Shell aliases documentation
- API endpoint documentation

### Technical Details
- Python 3.8+ compatibility
- Flask web framework with SocketIO
- SQLite database with relationship mapping
- Bootstrap 5 UI with FontAwesome icons
- Modular architecture with separation of concerns
