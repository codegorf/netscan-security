#!/usr/bin/env python3
"""
Test script for Network Scanner Tool
Run this to verify the installation and basic functionality
"""

import os
import sys
import sqlite3
import socket
import subprocess

def test_database():
    """Test database functionality"""
    print("🗄️  Testing database...")
    try:
        from database import DatabaseManager
        db = DatabaseManager("test_network_scan.db")
        
        # Test adding a host
        test_host = {
            'ip_address': '192.168.1.1',
            'hostname': 'test-host',
            'is_pingable': True,
            'mac_address': '00:11:22:33:44:55',
            'vendor': 'Test Vendor'
        }
        
        host_id = db.add_or_update_host(test_host)
        hosts = db.get_all_hosts()
        
        # Cleanup
        os.remove("test_network_scan.db")
        
        if len(hosts) > 0:
            print("✅ Database test passed")
            return True
        else:
            print("❌ Database test failed")
            return False
            
    except Exception as e:
        print(f"❌ Database test failed: {e}")
        return False

def test_scanner():
    """Test scanner functionality"""
    print("🔍 Testing scanner...")
    try:
        from scanner import NetworkScanner
        from database import DatabaseManager
        
        db = DatabaseManager("test_network_scan.db")
        scanner = NetworkScanner(db)
        
        # Test ping functionality
        result = scanner.ping_host('127.0.0.1')  # localhost should always work
        
        # Cleanup
        if os.path.exists("test_network_scan.db"):
            os.remove("test_network_scan.db")
        
        if result:
            print("✅ Scanner test passed")
            return True
        else:
            print("❌ Scanner test failed")
            return False
            
    except Exception as e:
        print(f"❌ Scanner test failed: {e}")
        return False

def test_dependencies():
    """Test required dependencies"""
    print("📦 Testing dependencies...")
    
    required_modules = [
        'flask',
        'sqlite3',
        'socket',
        'subprocess',
        'threading',
        'ipaddress',
        'concurrent.futures'
    ]
    
    optional_modules = [
        'scapy',
        'nmap',
        'netifaces',
        'dns',
        'getmac',
        'ping3'
    ]
    
    missing_required = []
    missing_optional = []
    
    for module in required_modules:
        try:
            __import__(module)
        except ImportError:
            missing_required.append(module)
    
    for module in optional_modules:
        try:
            __import__(module)
        except ImportError:
            missing_optional.append(module)
    
    if missing_required:
        print(f"❌ Missing required modules: {', '.join(missing_required)}")
        return False
    
    if missing_optional:
        print(f"⚠️  Missing optional modules: {', '.join(missing_optional)}")
        print("   Some features may not be available")
    
    print("✅ Dependencies test passed")
    return True

def test_network_tools():
    """Test external network tools"""
    print("🛠️  Testing network tools...")
    
    tools = ['ping', 'arp']
    optional_tools = ['nmap', 'nbtscan']
    
    missing_tools = []
    missing_optional = []
    
    for tool in tools:
        try:
            subprocess.run([tool, '--help'], capture_output=True, timeout=5)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            try:
                subprocess.run(['which', tool], capture_output=True, check=True)
            except subprocess.CalledProcessError:
                missing_tools.append(tool)
    
    for tool in optional_tools:
        try:
            subprocess.run([tool, '--help'], capture_output=True, timeout=5)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            try:
                subprocess.run(['which', tool], capture_output=True, check=True)
            except subprocess.CalledProcessError:
                missing_optional.append(tool)
    
    if missing_tools:
        print(f"❌ Missing required tools: {', '.join(missing_tools)}")
        return False
    
    if missing_optional:
        print(f"⚠️  Missing optional tools: {', '.join(missing_optional)}")
        print("   Install with: brew install " + " ".join(missing_optional))
    
    print("✅ Network tools test passed")
    return True

def test_permissions():
    """Test file permissions"""
    print("🔐 Testing permissions...")
    
    try:
        # Test write permission in current directory
        test_file = "test_permission.txt"
        with open(test_file, 'w') as f:
            f.write("test")
        os.remove(test_file)
        
        print("✅ Permissions test passed")
        return True
        
    except Exception as e:
        print(f"❌ Permissions test failed: {e}")
        return False

def run_all_tests():
    """Run all tests"""
    print("🧪 Network Scanner Tool - Test Suite")
    print("=" * 40)
    
    tests = [
        ("Dependencies", test_dependencies),
        ("Permissions", test_permissions),
        ("Network Tools", test_network_tools),
        ("Database", test_database),
        ("Scanner", test_scanner)
    ]
    
    passed = 0
    total = len(tests)
    
    for test_name, test_func in tests:
        print(f"\n📋 Running {test_name} test...")
        if test_func():
            passed += 1
    
    print("\n" + "=" * 40)
    print(f"🎯 Test Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! Your installation is ready.")
        print("\n🚀 Next steps:")
        print("   1. Start web interface: python main.py")
        print("   2. Or run CLI scan: python main.py --scan")
    else:
        print("⚠️  Some tests failed. Please check the installation.")
        return False
    
    return True

if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
