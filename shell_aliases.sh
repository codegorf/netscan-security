# Network Scanner Shell Aliases
# Add these lines to your ~/.zshrc file for easy access

# Quick start web interface
alias netscanner='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python main.py --web'

# Quick command-line scan
alias netscan='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python main.py --scan'

# Deep scan with port discovery
alias netdeep='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python main.py --scan --deep'

# Show network statistics
alias netstats='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python main.py --stats'

# Clean up database
alias netclean='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python cleanup_db.py --confirm'

# Thorough database audit
alias netaudit='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python audit_database.py --confirm'

# Update vendor information  
alias netvendors='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python update_vendors.py'

# Refresh vendor database
alias netrefresh='cd "/Users/williamkeith/python-scripts/pythong-network scan tool" && source venv/bin/activate && python main.py --refresh-vendors'

# Navigate to scanner directory
alias netdir='cd "/Users/williamkeith/python-scripts/pythong-network scan tool"'

echo "Network Scanner aliases loaded! 🔍"
echo "Available commands:"
echo "  netscanner  - Start web interface"
echo "  netscan     - Quick command-line scan"
echo "  netdeep     - Deep scan with ports"
echo "  netstats    - Show database stats"
echo "  netclean    - Clean up false positives"
echo "  netaudit    - Thorough database audit"
echo "  netvendors  - Update vendor information"
echo "  netrefresh  - Refresh vendor database"
echo "  netdir      - Go to scanner directory"
