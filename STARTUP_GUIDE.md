# Network Scanner - Quick Startup Guide

## 🚀 Starting the Network Scanner

### Method 1: Use the Startup Script (Easiest)
```bash
# Navigate to the project directory
cd "/Users/williamkeith/python-scripts/pythong-network scan tool"

# Run the startup script
./start_scanner.sh
```

Then open your browser to: **http://localhost:8080**

### Method 2: Manual Web Interface Start
```bash
# Navigate to the project directory
cd "/Users/williamkeith/python-scripts/pythong-network scan tool"

# Activate the virtual environment
source venv/bin/activate

# Start the web interface
python main.py --web
```

Then open your browser to: **http://localhost:8080**

### Method 3: Command Line Scan
```bash
# Navigate to the project directory
cd "/Users/williamkeith/python-scripts/pythong-network scan tool"

# Activate the virtual environment
source venv/bin/activate

# Run a quick scan
python main.py --scan

# Run a deep scan with port discovery
python main.py --scan --deep
```

### Method 4: Shell Aliases (For Frequent Use)
Add these to your `~/.zshrc` file:
```bash
# Copy the contents of shell_aliases.sh to your ~/.zshrc
source "/Users/williamkeith/python-scripts/pythong-network scan tool/shell_aliases.sh"
```

Then reload your shell:
```bash
source ~/.zshrc
```

Now you can use simple commands:
- `netscanner` - Start web interface
- `netscan` - Quick command-line scan  
- `netdeep` - Deep scan with ports
- `netstats` - Show database stats
- `netclean` - Clean up false positives

## 📊 Other Useful Commands

### View Database Statistics
```bash
python main.py --stats
```

### Clean Up False Positives
```bash
python cleanup_db.py --confirm
```

### Thorough Database Audit (Recommended)
```bash
python audit_database.py --confirm
```

### Update Vendor Information
```bash
python update_vendors.py
```

### Refresh Vendor Database
```bash
python main.py --refresh-vendors
```

### Scan Specific Networks
```bash
python main.py --scan --networks 192.168.1.0/24
```

## 🛠️ Troubleshooting

### If you get "command not found: python"
Try using `python3` instead:
```bash
python3 main.py --web
```

### If virtual environment doesn't activate
```bash
# Recreate the virtual environment
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### If port 8080 is busy
The web interface will automatically try ports 8081, 8082, etc.

## 📱 Default Networks Scanned
- 192.168.0.1-255
- 192.168.1.1-255

## 🎯 Features Available
- ✅ Real-time network scanning
- ✅ Host discovery with MAC addresses
- ✅ Port scanning and service detection
- ✅ SQLite database storage
- ✅ Web dashboard with host management
- ✅ Command-line interface
- ✅ Host notes and organization
