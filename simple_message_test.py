#!/usr/bin/env python3
"""
Simple message test for macOS Messages app
"""

import subprocess
import time

def open_messages_app():
    """Open the Messages app"""
    try:
        subprocess.run(['open', '-a', 'Messages'], check=True)
        print("📱 Opening Messages app...")
        time.sleep(2)  # Give it time to open
        return True
    except Exception as e:
        print(f"❌ Failed to open Messages: {e}")
        return False

def send_simple_message(phone_number):
    """Send a simple test message"""
    
    # First open Messages
    if not open_messages_app():
        return False
    
    # Simple AppleScript to send message
    applescript = f'''
    tell application "Messages"
        activate
        delay 1
        set targetBuddy to "{phone_number}"
        set targetService to 1st account whose service type = iMessage
        send "🛡️ Test from Network Security Monitor - {time.strftime('%H:%M:%S')}" to participant targetBuddy of targetService
    end tell
    '''
    
    try:
        print(f"📤 Attempting to send message to {phone_number}...")
        result = subprocess.run(
            ['osascript', '-e', applescript],
            capture_output=True,
            text=True,
            timeout=15
        )
        
        if result.returncode == 0:
            print("✅ Message sent successfully!")
            return True
        else:
            print(f"❌ AppleScript error: {result.stderr}")
            return False
            
    except subprocess.TimeoutExpired:
        print("❌ Timeout - Messages may not be responding")
        return False
    except Exception as e:
        print(f"❌ Error: {e}")
        return False

if __name__ == "__main__":
    print("🧪 Simple Messages Test")
    phone = input("Enter phone number to test (e.g., +1234567890): ")
    
    if phone.strip():
        send_simple_message(phone.strip())
    else:
        print("❌ No phone number provided")
