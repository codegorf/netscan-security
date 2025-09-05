#!/bin/bash

# Network Scanner Startup Script
# This script will start the network scanner web interface

echo "🔍 Starting Network Scanner..."
echo "================================"

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"

# Navigate to the project directory
cd "$SCRIPT_DIR"

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "❌ Virtual environment not found!"
    echo "Please run: python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt"
    exit 1
fi

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Check if required packages are installed
if ! python -c "import flask, ping3, netifaces" 2>/dev/null; then
    echo "⚠️  Installing required packages..."
    pip install -r requirements.txt
fi

# Start the web interface
echo "🌐 Starting web interface..."
echo "📱 Open your browser to: http://localhost:8080"
echo "⏹️  Press Ctrl+C to stop"
echo ""

python main.py --web
