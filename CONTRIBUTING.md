# Contributing to NetScan Security

Thank you for your interest in contributing to NetScan Security! This document provides guidelines for contributing to the project.

## 🤝 How to Contribute

### Reporting Issues
- Use the [GitHub Issues](https://github.com/yourusername/netscan-security/issues) page
- Search existing issues before creating a new one
- Provide detailed information including:
  - Operating system and Python version
  - Steps to reproduce the issue
  - Expected vs actual behavior
  - Screenshots if applicable

### Feature Requests
- Open an issue with the "enhancement" label
- Clearly describe the proposed feature
- Explain the use case and benefits
- Consider providing mockups or examples

### Pull Requests
1. **Fork the repository**
2. **Create a feature branch**
   ```bash
   git checkout -b feature/AmazingFeature
   ```
3. **Make your changes**
   - Follow the coding standards below
   - Add tests if applicable
   - Update documentation
4. **Commit your changes**
   ```bash
   git commit -m 'Add AmazingFeature: brief description'
   ```
5. **Push to your branch**
   ```bash
   git push origin feature/AmazingFeature
   ```
6. **Open a Pull Request**

## 📋 Coding Standards

### Python Code Style
- Follow PEP 8 guidelines
- Use meaningful variable and function names
- Add docstrings to classes and functions
- Keep functions focused and small
- Use type hints where appropriate

### Example:
```python
def scan_host(ip_address: str, timeout: int = 3) -> dict:
    """
    Scan a single host for basic connectivity.
    
    Args:
        ip_address: IP address to scan
        timeout: Timeout in seconds
        
    Returns:
        Dictionary containing scan results
    """
    # Implementation here
    pass
```

### HTML/CSS/JavaScript
- Use semantic HTML5 elements
- Follow Bootstrap conventions
- Keep JavaScript functions small and focused
- Use meaningful CSS class names
- Maintain the dark theme consistency

### Database Changes
- Always provide migration scripts
- Document schema changes
- Consider backward compatibility
- Test with existing data

## 🧪 Testing

### Before Submitting
- Test your changes thoroughly
- Run on different network configurations
- Verify the web interface works correctly
- Check for any console errors
- Test with both small and large networks

### Manual Testing Checklist
- [ ] Web interface loads correctly
- [ ] Network scanning works as expected
- [ ] Security dashboard updates properly
- [ ] Host details display correctly
- [ ] MAC address detection functions
- [ ] Database operations complete successfully

## 📁 Project Structure

Understanding the codebase:

```
netscan-security/
├── app.py                 # Main Flask application and routes
├── scanner.py            # Core network scanning functionality
├── database.py           # Database operations and schema
├── security_dashboard.py # Security monitoring and analysis
├── host_monitor.py       # Real-time host monitoring
├── host_profiler.py      # Detailed host profiling
├── templates/            # Jinja2 web templates
│   ├── base.html
│   ├── index.html
│   ├── hosts.html
│   ├── security_dashboard.html
│   └── host_detail.html
├── static/               # CSS, JavaScript, and images
└── suspicious_macs.txt   # Suspicious MAC address patterns
```

## 🎯 Areas for Contribution

### High Priority
- **Additional threat detection patterns**
- **Performance optimizations for large networks**
- **Enhanced security recommendations**
- **Mobile-responsive improvements**
- **API documentation and examples**

### Medium Priority
- **Additional export formats (JSON, XML)**
- **Advanced filtering and search**
- **Network topology visualization**
- **Custom scan profiles**
- **Email/webhook notifications**

### Nice to Have
- **Docker containerization**
- **Plugin system for custom scanners**
- **Integration with external threat feeds**
- **Network device fingerprinting**
- **Automated vulnerability scanning**

## 🔒 Security Considerations

When contributing security-related features:

- **Validate all inputs** to prevent injection attacks
- **Use secure coding practices** for network operations
- **Avoid storing sensitive data** in plain text
- **Consider rate limiting** for scanning operations
- **Test for edge cases** and error conditions

## 📚 Resources

- [Flask Documentation](https://flask.palletsprojects.com/)
- [Bootstrap 5 Documentation](https://getbootstrap.com/docs/5.1/)
- [Socket.IO Documentation](https://socket.io/docs/v4/)
- [Python Security Best Practices](https://python.org/dev/security/)

## 💬 Communication

- **GitHub Discussions** for general questions
- **GitHub Issues** for bugs and features
- **Pull Request comments** for code review

## 📝 License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for contributing to NetScan Security! 🚀
