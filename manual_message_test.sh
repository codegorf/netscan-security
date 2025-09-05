#!/bin/bash
# Manual test for Messages app
# Run this script to test sending a message manually

echo "🧪 Manual Messages Test"
echo "====================="
echo ""
echo "1. Make sure Messages app is open and you're signed in to iMessage"
echo "2. The recipient should be in your contacts or you've messaged them before"
echo ""

read -p "Enter phone number or email to test with: " RECIPIENT

if [ -z "$RECIPIENT" ]; then
    echo "❌ No recipient provided"
    exit 1
fi

echo ""
echo "📤 Sending test message to $RECIPIENT..."
echo ""

# AppleScript to send message
osascript << EOF
tell application "Messages"
    activate
    delay 2
    try
        set targetService to 1st account whose service type = iMessage
        set targetBuddy to participant "$RECIPIENT" of targetService
        send "🛡️ Network Security Test - $(date)" to targetBuddy
        display notification "Message sent successfully!" with title "Network Security Monitor"
    on error errorMessage
        display dialog "Error: " & errorMessage buttons {"OK"} default button "OK"
    end try
end tell
EOF

echo "✅ AppleScript executed. Check Messages app to see if it was sent."
echo ""
echo "💡 If this worked, you can integrate messaging into your security monitor!"
