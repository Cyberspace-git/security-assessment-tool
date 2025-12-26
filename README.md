# SecurityBuddy (Security Assessment Tool )

A comprehensive Windows-based security assessment tool that performs information gathering, scanning, enumeration, vulnerability assessment, threat assessment, risk analysis, and report generation.

**Version:** 1.0.1

[![GitHub](https://img.shields.io/badge/GitHub-Repository-blue)](https://github.com/cyberspace-git/security-assessment-tool)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://www.python.org/)

> See [CHANGELOG.md](CHANGELOG.md) for detailed change history and recent bug fixes.

## Features

### 1. Information Gathering
- Domain information (WHOIS, DNS records)
- IP address information (GeoIP, reverse DNS)
- SSL/TLS certificate information
- Subdomain enumeration
- Email information gathering

### 2. Scanning
- **Port Scanning**: Fast multi-threaded port scanning
- **Network Scanning**: Network ping sweeps and host discovery
- **Vulnerability Scanning**: Checks for common vulnerabilities and misconfigurations
- **Full Scan**: Comprehensive scanning combining multiple techniques

### 3. Enumeration
- **Service Enumeration**: Banner grabbing and service identification
- **User Enumeration**: SMTP and SMB user enumeration attempts
- **DNS Enumeration**: DNS zone transfers and subdomain discovery
- **SMB Enumeration**: Share enumeration and SMB service analysis

### 4. Vulnerability Assessment
- SSL/TLS vulnerability checks (including certificate expiration analysis)
- HTTP security header analysis
- Common vulnerability detection
- Exposed service identification
- Security misconfiguration detection
- Independent vulnerability tracking per target (each assessment is isolated)

### 5. Threat Assessment & Management
- Threat identification based on scan results
- Impact assessment (Confidentiality, Integrity, Availability)
- Threat prioritization
- Mitigation recommendations

### 6. Risk Analysis
- Comprehensive risk scoring
- Risk prioritization
- Likelihood and impact assessment
- Remediation recommendations

### 7. Report Generation
- **PDF Reports**: Professional PDF reports (requires reportlab)
- **HTML Reports**: Web-friendly HTML reports
- **TXT Reports**: Plain text reports
- **JSON Reports**: Machine-readable JSON format

## Installation

### Prerequisites
- Python 3.8 or higher
- Windows OS (designed for Windows, but may work on other platforms)
- Administrator privileges (recommended for some scanning features)

### Setup

1. Clone or download this repository

2. Install required dependencies:
```bash
pip install -r requirements.txt
```

3. (Optional) Install additional tools for enhanced functionality:
   - Install `nmap` for advanced port scanning
   - Obtain API keys for services like Shodan, HaveIBeenPwned (for enhanced features)

## Usage

### Running the Application

1. Navigate to the project directory:
```bash
cd security_assessment_tool
```

2. Run the main application:
```bash
python main.py
```

### Using the Tool

1. **Information Gathering Tab**
   - Enter a target (domain, IP address, or email)
   - Click "Gather Information"
   - Review the gathered information

2. **Scanning Tab**
   - Enter target IP/network
   - Select scan type (Port Scan, Network Scan, Vulnerability Scan, Full Scan)
   - Specify port range (e.g., 1-1000)
   - Click "Start Scan"

3. **Enumeration Tab**
   - Enter target
   - Select enumeration type
   - Click "Start Enumeration"

4. **Vulnerability Assessment Tab**
   - Enter target
   - Click "Assess Vulnerabilities"

5. **Threat Assessment Tab**
   - Enter target/asset
   - Click "Assess Threats"
   - Review threat analysis and recommendations

6. **Risk Analysis Tab**
   - Click "Analyze Risks" to analyze all collected data
   - Review risk scores and prioritization

7. **Reports Tab**
   - Select report format (PDF, HTML, TXT, JSON)
   - Click "Generate Report"
   - Reports are saved in the `reports/` directory

## Important Notes

### Legal and Ethical Use
⚠️ **WARNING**: This tool is for authorized security testing only. 

- Only use this tool on systems you own or have explicit written permission to test
- Unauthorized scanning and assessment is illegal in most jurisdictions
- Always obtain proper authorization before conducting security assessments
- Respect privacy and data protection laws
- Use responsibly and ethically

### Limitations
- Some features may require additional tools or API keys
- Network scanning requires appropriate network access
- Some advanced features may require administrator privileges
- The tool is designed for educational and authorized testing purposes

## Project Structure

```
security_assessment_tool/
├── main.py                      # Main application entry point
├── modules/
│   ├── __init__.py
│   ├── info_gathering.py       # Information gathering module
│   ├── scanner.py              # Network and port scanning module
│   ├── enumeration.py          # Enumeration module
│   ├── vulnerability_assessment.py  # Vulnerability assessment module
│   ├── threat_assessment.py    # Threat assessment module
│   ├── risk_analysis.py        # Risk analysis module
│   └── report_generator.py     # Report generation module
├── reports/                     # Generated reports directory
├── requirements.txt            # Python dependencies
└── README.md                   # This file
```

## Troubleshooting

### Common Issues

1. **Import Errors**
   - Ensure all dependencies are installed: `pip install -r requirements.txt`
   - Some optional dependencies may not be required for basic functionality

2. **Permission Errors**
   - Some scanning operations may require administrator privileges
   - Run the application as administrator if needed

3. **Network Timeout Errors**
   - Check your network connection
   - Some targets may be blocking or filtering requests
   - Adjust timeout values in the code if needed

4. **DNS Resolution Errors**
   - Check your DNS configuration
   - Ensure internet connectivity

5. **PDF Generation Issues**
   - If PDF generation fails, the tool will fall back to HTML format
   - Install reportlab: `pip install reportlab`

## Future Enhancements

Potential future improvements:
- Integration with vulnerability databases (CVE, NVD)
- API integrations (Shodan, VirusTotal, etc.)
- Advanced exploitation modules (for authorized testing)
- Real-time monitoring capabilities
- Database storage for scan results
- Scheduled scanning capabilities
- Web-based interface option

## Contributing

Contributions are welcome! Please ensure that:
- Code follows Python best practices
- Security considerations are maintained
- Documentation is updated
- Legal and ethical guidelines are followed

## License

This tool is provided for educational and authorized security testing purposes. Use responsibly and in accordance with applicable laws and regulations.

## Disclaimer

This tool is provided "as is" without warranty of any kind. The authors and contributors are not responsible for any misuse or damage caused by this tool. Users are solely responsible for ensuring they have proper authorization before using this tool.

## Support

For issues, questions, or contributions, please open an issue in the project repository.

---

**Remember: Always obtain proper authorization before conducting security assessments!**

