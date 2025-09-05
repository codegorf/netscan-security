# NetScan Security - Advanced Network Scanner & Security Monitor

🔍 **Professional Network Discovery & Security Analysis Tool**

A comprehensive network scanner with real-time security monitoring, threat detection, and an intuitive web interface. Perfect for network administrators, security professionals, and penetration testers.

![NetScan Dashboard](https://img.shields.io/badge/Status-Active-brightgreen) ![Python](https://img.shields.io/badge/Python-3.8+-blue) ![License](https://img.shields.io/badge/License-MIT-yellow)

## ✨ Features

### 🌐 **Network Discovery**
- **Multi-range scanning** (CIDR, IP ranges, single IPs)
- **Live network monitoring** with real-time updates
- **Host profiling** with OS detection and service fingerprinting
- **MAC address vendor identification**
- **Automatic host classification** and device type detection

### �️ **Security Monitoring**
- **Real-time threat detection** with severity classification
- **Suspicious MAC address detection** (hacker patterns, spoofing)
- **Port scan detection** and anomaly analysis
- **Security event logging** and alerting
- **Risk scoring** with actionable recommendations

### �️ **Threat Intelligence**
- **Hacker MAC pattern detection** (DE:AD:BE:EF, 13:37, etc.)
- **Penetration testing tool identification**
- **WiFi Pineapple and attack device detection**
- **Spoofing and duplicate MAC detection**
- **Behavioral anomaly detection**

### � **Web Interface**
- **Modern dark theme** with responsive design
- **Interactive host management** with detailed profiles
- **Security dashboard** with live monitoring
- **Host notes and documentation**
- **Export capabilities** (CSV, JSON)
- **Real-time notifications** and alerts

### 🔧 **Advanced Features**
- **Background monitoring** with automatic updates
- **Database storage** with comprehensive history
- **SocketIO real-time updates**
- **Configurable scan profiles**
- **API endpoints** for integration
- **Shell aliases** for quick access

## Installation

### Prerequisites

This tool is optimized for macOS M1 Mac Mini and requires Python 3.8+.

```bash
# Install Python dependencies
pip install -r requirements.txt

# For enhanced functionality, install optional tools:
brew install nmap nbtscan
```

### Dependencies

Core Python packages:
- `flask` - Web framework
- `sqlite3` - Database (included with Python)
- `scapy` - Network packet manipulation
- `python-nmap` - Nmap integration
- `netifaces` - Network interface information
- `dnspython` - DNS resolution
- `getmac` - MAC address utilities
- `ping3` - Ping functionality

## Usage

### Web Interface (Recommended)

Start the web server:
```bash
python main.py
```

Then open your browser to `http://localhost:5000`

### Command Line Interface

Quick network scan:
```bash
python main.py --scan
```

Deep scan with port discovery:
```bash
python main.py --scan --deep
```

Scan specific networks:
```bash
python main.py --scan --networks 192.168.1.0/24 10.0.0.1-50
```

Show database statistics:
```bash
python main.py --stats
```

### Configuration Options

The tool supports various scan configurations:

- **Quick Scan**: Ping sweep + basic host information
- **Standard Scan**: Includes common port scanning
- **Deep Scan**: Comprehensive port scan + OS detection
- **Custom Scan**: User-defined parameters

## Network Targets

By default, the tool scans:
- 192.168.0.1-255
- 192.168.1.1-255

You can specify custom targets using:
- CIDR notation: `192.168.1.0/24`
- IP ranges: `192.168.1.1-50`
- Individual IPs: `192.168.1.100`

## Database Schema

The tool uses SQLite with the following main tables:

### hosts
- Host information (IP, MAC, hostname, vendor, etc.)
- Operating system detection results
- Network naming (DNS, mDNS, SMB)
- Discovery and activity timestamps
- Custom notes

### ports
- Open port information per host
- Service identification and versions
- Banner information
- Scan timestamps

### scan_history
- Complete scan session logs
- Performance metrics
- Target configurations

## Web Interface Features

### Dashboard
- Network overview with statistics
- Quick action buttons
- Recent discoveries
- Scan status monitoring

### Host Management
- Detailed host information
- Port and service listings
- Custom notes and annotations
- Individual host rescanning

### Scan Configuration
- Multiple scan presets
- Custom parameter configuration
- Real-time progress monitoring
- Results visualization

## macOS Optimization

This tool is specifically optimized for macOS M1 Mac Mini:

- Uses macOS-native networking tools where available
- Leverages Bonjour/mDNS for service discovery
- Optimized for Apple Silicon performance
- Integrates with macOS network stack

## Security Considerations

- **Passive scanning**: Minimize network impact
- **Rate limiting**: Configurable scan speeds
- **Local database**: All data stored locally
- **No external dependencies**: No cloud services required

## Troubleshooting

### Permission Issues
Some advanced features may require elevated privileges:
```bash
sudo python main.py --scan --deep
```

### Network Access
Ensure your Mac has network access and appropriate firewall settings.

### Performance Tuning
Adjust thread counts and timeouts based on your network:
- Use fewer threads for slower networks
- Increase timeouts for remote networks
- Enable aggressive mode for faster local scans

## Development

### Project Structure
```
network-scanner/
├── main.py              # Main application entry point
├── app.py               # Flask web application
├── scanner.py           # Core scanning functionality
├── database.py          # Database management
├── requirements.txt     # Python dependencies
└── templates/           # Web interface templates
    ├── base.html
    ├── index.html
    ├── hosts.html
    ├── host_detail.html
    └── scan.html
```

### Contributing
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is released under the MIT License. See LICENSE file for details.

## Support

For issues, feature requests, or questions:
1. Check the troubleshooting section
2. Review existing issues
3. Create a new issue with detailed information

## Support the Project

**Help keep networks secure!** Your support accelerates threat detection, expands our hacker pattern database, and keeps this tool free.

[![Donate with PayPal](https://raw.githubusercontent.com/stefan-niedermann/paypal-donate-button/master/paypal-donate-button.png)](https://www.paypal.com/donate/?hosted_button_id=GWNNU5ES96FS6)

---

**Note**: This tool is designed for network administration and security assessment of networks you own or have permission to scan. Always comply with applicable laws and organizational policies.
