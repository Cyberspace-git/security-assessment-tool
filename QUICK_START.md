# Quick Start Guide

## Installation

1. **Install Python Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the Application:**
   
   **Option 1: Using Python directly**
   ```bash
   python main.py
   ```
   
   **Option 2: Using the batch file (Windows)**
   ```bash
   run.bat
   ```

## Basic Usage Workflow

### 1. Information Gathering
- Open the "Information Gathering" tab
- Enter a target (domain, IP, or email address)
- Click "Gather Information"
- Review the collected information (WHOIS, DNS, SSL certificates, etc.)

### 2. Scanning
- Open the "Scanning" tab
- Enter target IP address or network range
- Select scan type:
  - **Port Scan**: Scans for open ports
  - **Network Scan**: Discovers active hosts
  - **Vulnerability Scan**: Checks for common vulnerabilities
  - **Full Scan**: Comprehensive scan combining all methods
- Enter port range (e.g., 1-1000)
- Click "Start Scan"

### 3. Enumeration
- Open the "Enumeration" tab
- Enter target
- Select enumeration type:
  - **Service Enumeration**: Identifies running services
  - **User Enumeration**: Attempts user enumeration
  - **DNS Enumeration**: DNS records and subdomain discovery
  - **SMB Enumeration**: SMB share enumeration
- Click "Start Enumeration"

### 4. Vulnerability Assessment
- Open the "Vulnerability Assessment" tab
- Enter target
- Click "Assess Vulnerabilities"
- Review detected vulnerabilities and security issues

### 5. Threat Assessment
- Open the "Threat Assessment" tab
- Enter target/asset name
- Click "Assess Threats"
- Review threat analysis and mitigation recommendations

### 6. Risk Analysis
- Open the "Risk Analysis" tab
- Click "Analyze Risks" (uses data from previous assessments)
- Review risk scores, prioritization, and remediation recommendations

### 7. Generate Report
- Open the "Reports" tab
- Select report format (PDF, HTML, TXT, or JSON)
- Click "Generate Report"
- Reports are saved in the `reports/` directory

## Tips

- Run assessments in sequence for comprehensive analysis
- Information gathering should typically be done first
- Risk analysis benefits from having multiple assessment results
- Reports combine all assessment data

## Important Reminders

⚠️ **Always obtain proper authorization before scanning or assessing systems!**
- Only test systems you own or have explicit permission to test
- Unauthorized scanning is illegal in most jurisdictions
- Use responsibly and ethically

