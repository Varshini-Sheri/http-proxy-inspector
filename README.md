# Malicious HTTP Proxy

A Python-based HTTP proxy server demonstrating various man-in-the-middle attack techniques including traffic interception, credential harvesting, JavaScript injection, and phishing attacks. This tool is designed for security research and educational purposes.

## Overview

This proxy system intercepts and manipulates HTTP traffic in real-time, demonstrating how attackers can compromise unencrypted web communications. It operates in two modes: passive (monitoring and logging) and active (content injection and manipulation).

## Features

### Passive Mode
- **Credential Harvesting**: Extracts usernames, passwords, and email addresses from HTTP traffic
- **Sensitive Data Detection**: Identifies credit card numbers, social security numbers, and personal information
- **PII Collection**: Captures names, addresses, and phone numbers
- **Cookie Extraction**: Logs all HTTP cookies for session hijacking analysis

### Active Mode
- **JavaScript Injection**: Injects custom JavaScript into web pages
- **Browser Fingerprinting**: Collects client browser information (user agent, screen resolution, language)
- **Phishing Simulation**: Serves fake login pages for targeted domains
- **Traffic Manipulation**: Demonstrates real-time content modification

## Requirements

- Python 3.5 or later
- Standard Python libraries
- Packet manipulation modules (allowed for network operations)

## Installation

```bash
git clone https://github.com/yourusername/http-proxy-inspector.git
cd http-proxy-inspector

```

## Usage

```bash
python proxy.py -m [active|passive] [listening_ip] [listening_port]
```

**Arguments:**
- `-m`: Operating mode - `active` or `passive`
- `listening_ip`: IP address for the proxy to bind to
- `listening_port`: Port for the proxy to listen on

**Examples:**

Passive monitoring mode:
```bash
python proxy.py -m passive 127.0.0.1 8080
```

Active injection mode:
```bash
python proxy.py -m active 0.0.0.0 8888
```

## Operating Modes

### Passive Mode

In passive mode, the proxy monitors traffic and extracts sensitive information, logging everything to `info_1.txt`.

**Captured Information:**
- Credentials (usernames/emails and passwords) from forms and URL parameters
- Payment information (credit card numbers)
- Personal identifiable information (SSNs)
- Contact details (names, addresses, phone numbers)
- HTTP cookies and session tokens

The system uses regex patterns to identify various data formats and capture nuances in different input types across both request and response packets.

### Active Mode

In active mode, the proxy injects JavaScript code into HTTP responses to collect client-side information.

**Injected JavaScript:**
- Extracts user agent string
- Captures screen resolution
- Identifies browser language
- Sends data back to proxy as GET request

**Data Exfiltration Format:**
```
http://[proxy_ip]/?user-agent=USER_AGENT&screen=SCREEN_RES&lang=LANGUAGE
```

Collected information is parsed and saved to `info_2.txt` in a readable format.

**Phishing Attack:**
When users attempt to connect to a predefined domain (e.g., `example.com`), the proxy serves a fake login page designed to capture credentials. The phishing page demonstrates attack capabilities without using actual copyrighted materials.

## Configuration

### Browser Setup

To route traffic through the proxy:

1. Open browser settings
2. Navigate to Network/Proxy settings
3. Configure HTTP proxy:
   - **Proxy IP**: Your proxy server IP
   - **Port**: Your proxy listening port
4. Save settings

All HTTP traffic will now flow through the proxy for analysis.

## Testing

### Test Environment

A test page is available for validation:
```
http://cs468.cs.uic.edu/test_page.html
```

This page contains sample data to verify the proxy's extraction capabilities.

### Testing Procedure

1. **Start the proxy**:
   ```bash
   python proxy.py -m passive 127.0.0.1 8080
   ```

2. **Configure browser** to use the proxy

3. **Visit test URLs** to generate traffic

4. **Check output files** (`info_1.txt`, `info_2.txt`) for captured data

5. **Test phishing** by navigating to the target domain

## Output Files

### info_1.txt (Passive Mode)
Contains all extracted sensitive information:
- Credentials and authentication data
- Financial information
- Personal identifiable information
- Session cookies and tokens

### info_2.txt (Active Mode)
Contains browser fingerprinting data:
- User agent strings
- Screen resolutions
- Browser languages
- Client identification information

## Technical Implementation

### Regular Expressions
The proxy uses comprehensive regex patterns to identify:
- Email formats (various TLDs and domains)
- Credit card patterns (Visa, Mastercard, Amex, Discover)
- Social security numbers (with and without dashes)
- Phone numbers (US/Canadian formats)
- Common name patterns
- Address formats

### JavaScript Injection
The system identifies HTML responses and injects code before the closing `</body>` tag:
```javascript
// Injected code extracts:
- navigator.userAgent
- screen.width + "x" + screen.height
- navigator.language
```

### Phishing Implementation
The proxy detects specific domain requests and serves custom HTML responses with login forms, demonstrating how attackers can intercept and manipulate user interactions.

## Project Structure

```
http-proxy-inspector/
├── proxy.py            # Main proxy implementation
├── info_1.txt         # Passive mode output
├── info_2.txt         # Active mode output
├── explanation.txt    # Technical approach documentation
└── README.md          # This file
```

## Security Research Applications

This tool demonstrates:
- Risks of unencrypted HTTP traffic
- Man-in-the-middle attack vectors
- Importance of HTTPS/TLS
- Content Security Policy (CSP) effectiveness
- Browser security model limitations

## Ethical Considerations

**CRITICAL WARNINGS**:

- **Legal Use Only**: Only use in authorized testing environments
- **Never deploy** against networks or systems without explicit permission
- **Violation of laws** including CFAA, wiretapping statutes, and privacy laws may result in criminal prosecution
- Intended for **security research and education** only
- Test only on networks you own or have written authorization to test

## Defense Mechanisms

Understanding this tool helps implement defenses:
- Enforce HTTPS everywhere
- Implement HSTS (HTTP Strict Transport Security)
- Use certificate pinning
- Deploy Content Security Policy headers
- Monitor for suspicious proxy configurations
- Educate users about HTTPS indicators

## Future Enhancements

- [ ] HTTPS interception (with certificate generation)
- [ ] WebSocket traffic manipulation
- [ ] Advanced evasion techniques
- [ ] Pattern-based traffic filtering
- [ ] Real-time traffic visualization
- [ ] Protocol-specific handlers (FTP, SMTP)

## Resources

- OWASP Top 10
- HTTP Protocol Specification (RFC 7230-7235)
- JavaScript Security Best Practices
- Network Security Fundamentals