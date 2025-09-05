#!/usr/bin/env python3
"""
Message notification integration for Network Security Monitor
Add this to your security_monitor.py for SMS/iMessage alerts
"""

import subprocess
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

class MessageNotifier:
    """Handle SMS/iMessage notifications for security events"""
    
    def __init__(self, enabled=False, recipients=None):
        self.enabled = enabled
        self.recipients = recipients or []
        
    def add_recipient(self, phone_number):
        """Add a phone number to notification list"""
        if phone_number not in self.recipients:
            self.recipients.append(phone_number)
            
    def remove_recipient(self, phone_number):
        """Remove a phone number from notification list"""
        if phone_number in self.recipients:
            self.recipients.remove(phone_number)
            
    def send_security_alert(self, event_type, severity, description, source_ip=None):
        """
        Send security alert via iMessage
        
        Args:
            event_type (str): Type of security event
            severity (str): Severity level (LOW, MEDIUM, HIGH, CRITICAL)
            description (str): Event description
            source_ip (str): Source IP if applicable
        """
        if not self.enabled or not self.recipients:
            return False
            
        # Format the alert message
        timestamp = datetime.now().strftime("%H:%M:%S")
        severity_emoji = {
            'LOW': '🟡',
            'MEDIUM': '🟠', 
            'HIGH': '🔴',
            'CRITICAL': '🚨'
        }.get(severity, '⚠️')
        
        message = f"{severity_emoji} SECURITY ALERT {severity_emoji}\\n"
        message += f"Time: {timestamp}\\n"
        message += f"Type: {event_type}\\n"
        message += f"Severity: {severity}\\n"
        if source_ip:
            message += f"Source: {source_ip}\\n"
        message += f"Details: {description}"
        
        # Send to all recipients
        success_count = 0
        for recipient in self.recipients:
            if self._send_imessage(recipient, message):
                success_count += 1
                
        logger.info(f"Sent security alert to {success_count}/{len(self.recipients)} recipients")
        return success_count > 0
        
    def _send_imessage(self, recipient, message):
        """Internal method to send iMessage via AppleScript"""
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
                logger.info(f"Message sent successfully to {recipient}")
                return True
            else:
                logger.error(f"Failed to send message to {recipient}: {result.stderr}")
                return False
                
        except subprocess.TimeoutExpired:
            logger.error(f"Timeout sending message to {recipient}")
            return False
        except Exception as e:
            logger.error(f"Error sending message to {recipient}: {e}")
            return False
            
    def test_notification(self, test_recipient=None):
        """Send a test notification"""
        recipients = [test_recipient] if test_recipient else self.recipients
        
        if not recipients:
            print("❌ No recipients configured for testing")
            return False
            
        test_message = f"🛡️ Network Security Monitor Test\\nTime: {datetime.now().strftime('%H:%M:%S')}\\nThis is a test notification."
        
        success_count = 0
        for recipient in recipients:
            print(f"📤 Sending test message to {recipient}...")
            if self._send_imessage(recipient, test_message):
                success_count += 1
                print(f"✅ Test message sent to {recipient}")
            else:
                print(f"❌ Failed to send test message to {recipient}")
                
        return success_count > 0

# Example usage:
if __name__ == "__main__":
    print("🧪 Testing Message Notification System")
    
    # Create notifier
    notifier = MessageNotifier(enabled=True)
    
    # Get test recipient
    test_phone = input("Enter phone number for testing (or press Enter to skip): ").strip()
    
    if test_phone:
        notifier.add_recipient(test_phone)
        
        # Test basic notification
        print("\\n📱 Testing basic notification...")
        notifier.test_notification()
        
        # Test security alert
        print("\\n🛡️ Testing security alert...")
        notifier.send_security_alert(
            event_type="UNAUTHORIZED_DEVICE",
            severity="HIGH", 
            description="Unknown device detected on network",
            source_ip="192.168.1.100"
        )
        
        print("\\n✅ Test completed!")
    else:
        print("❌ No phone number provided for testing")
