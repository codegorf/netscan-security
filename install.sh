#!/bin/bash

# Network Scanner Tool - Installation Script for macOS
# This script installs dependencies and sets up the environment

echo "🔧 Network Scanner Tool - macOS Setup"
echo "====================================="

# Check if running on macOS
if [[ "$OSTYPE" != "darwin"* ]]; then
    echo "❌ This script is designed for macOS only."
    exit 1
fi

# Check Python version
echo "🐍 Checking Python version..."
python_version=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
required_version="3.8"

if [ "$(printf '%s\n' "$required_version" "$python_version" | sort -V | head -n1)" = "$required_version" ]; then
    echo "✅ Python $python_version is compatible"
else
    echo "❌ Python $required_version or higher is required. Found: $python_version"
    echo "Please install a newer version of Python"
    exit 1
fi

# Check if Homebrew is installed
echo "🍺 Checking Homebrew..."
if ! command -v brew &> /dev/null; then
    echo "❌ Homebrew not found. Installing Homebrew..."
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
else
    echo "✅ Homebrew is installed"
fi

# Install system dependencies
echo "📦 Installing system dependencies..."
brew update
brew install nmap nbtscan dns-sd

# Create virtual environment
echo "🏗️  Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Upgrade pip
echo "⬆️  Upgrading pip..."
pip install --upgrade pip

# Install Python dependencies
echo "📦 Installing Python dependencies..."
pip install -r requirements.txt

# Create database
echo "🗄️  Initializing database..."
python main.py --setup

# Set execute permissions
echo "🔧 Setting file permissions..."
chmod +x main.py
chmod +x install.sh

echo ""
echo "✅ Installation completed successfully!"
echo ""
echo "🚀 Quick Start:"
echo "   1. Activate virtual environment: source venv/bin/activate"
echo "   2. Start web interface:          python main.py"
echo "   3. Open browser to:              http://localhost:5000"
echo ""
echo "📋 Command Line Usage:"
echo "   Quick scan:                      python main.py --scan"
echo "   Deep scan:                       python main.py --scan --deep"
echo "   Show help:                       python main.py --help"
echo ""
echo "⚡ For best performance, consider running with sudo for advanced features:"
echo "   sudo python main.py --scan --deep"
echo ""
echo "🔍 Happy scanning!"
