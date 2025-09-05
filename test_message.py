#!/usr/bin/env python3
"""
Test script to send messages via macOS Messages app
"""

import subprocess
import sys

def send_imessage(recipient, message):
    """
    Send an iMessage using AppleScript
    
    Args:
        recipient (str): Phone number or email address
        message (str): Message text to send
    
    Returns:
        bool: True if successful, False otherwise
    """
    applescript = f'''
    tell application "Messages"
        set targetService to 1st account whose service type = iMessage
        set targetBuddy to participant "{recipient}" of targetService
        send "{message}" to targetBuddy
    end tell
    '''
    
    try:
        result = subprocess.run(
            ['osascript', '-e', applescript],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        if result.returncode == 0:
            print(f"✅ Message sent successfully to {recipient}")
            return True
        else:
            print(f"❌ Failed to send message: {result.stderr}")
            return False
            
    except subprocess.TimeoutExpired:
        print("❌ Timeout while sending message")
        return False
    except Exception as e:
        print(f"❌ Error sending message: {e}")
        return False

def test_message_functionality():
    """Test the messaging functionality"""
    print("🧪 Testing macOS Messages integration...")
    
    # Get recipient from user
    recipient = input("📱 Enter phone number or email address to test with: ").strip()
    
    if not recipient:
        print("❌ No recipient provided")
        return
    
    # Test message
    test_message = "🛡️ Network Security Monitor Test - This is a test message from your network security system."
    
    print(f"📤 Sending test message to {recipient}...")
    success = send_imessage(recipient, test_message)
    
    if success:
        print("🎉 Test completed successfully!")
        print("💡 You can now integrate this into your security monitoring system.")
    else:
        print("⚠️  Test failed. Please check:")
        print("   - Messages app is running")
        print("   - You're signed into iMessage")
        print("   - The recipient is valid")

if __name__ == "__main__":
    test_message_functionality()
