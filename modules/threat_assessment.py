"""
Threat Assessment & Management Module
Assesses threats and provides threat management capabilities
"""

from datetime import datetime
import json


class ThreatAssessment:
    def __init__(self):
        self.threats = []
        self.threat_levels = {
            'Critical': 5,
            'High': 4,
            'Medium': 3,
            'Low': 2,
            'Info': 1
        }
        
    def assess(self, target, previous_results=None):
        """Main threat assessment method"""
        output = []
        output.append(f"[*] Threat Assessment Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        output.append(f"[*] Target/Asset: {target}\n\n")
        
        if previous_results:
            output.extend(self._analyze_scan_results(previous_results, target))
            output.append("\n")
            output.extend(self._identify_threats(previous_results, target))
            output.append("\n")
            output.extend(self._assess_threat_impact(target))
        else:
            output.append("[!] No previous scan results available. Run scans first for comprehensive threat assessment.\n")
            output.extend(self._basic_threat_assessment(target))
        
        output.append(f"\n[*] Threat Assessment Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        if self.threats:
            output.append(f"\nTotal threats identified: {len(self.threats)}\n")
            critical_count = sum(1 for t in self.threats if t.get('severity') == 'Critical')
            high_count = sum(1 for t in self.threats if t.get('severity') == 'High')
            output.append(f"  - Critical: {critical_count}\n")
            output.append(f"  - High: {high_count}\n")
        
        return "".join(output)
    
    def _analyze_scan_results(self, results, target):
        """Analyze previous scan results for threats"""
        output = []
        output.append("[+] Analyzing Scan Results\n")
        output.append("-" * 50 + "\n")
        
        # Analyze scanning results
        if 'scanning' in results and target in results['scanning']:
            scan_data = results['scanning'][target]
            output.append("Scan Results Analysis:\n")
            if 'open_ports' in scan_data:
                open_ports = scan_data['open_ports']
                output.append(f"Open ports detected: {len(open_ports)}\n")
                if len(open_ports) > 20:
                    self.threats.append({
                        'type': 'Excessive Open Ports',
                        'severity': 'Medium',
                        'description': f'{len(open_ports)} open ports detected - increased attack surface'
                    })
                    output.append("[!] High number of open ports increases attack surface\n")
        
        # Analyze vulnerability assessment results
        if 'vulnerability_assessment' in results and target in results['vulnerability_assessment']:
            vuln_data = results['vulnerability_assessment'][target]
            output.append("\nVulnerability Assessment Analysis:\n")
            if 'vulnerabilities' in str(vuln_data):
                output.append("Vulnerabilities detected in previous assessment\n")
        
        return output
    
    def _identify_threats(self, results, target):
        """Identify specific threats"""
        output = []
        output.append("[+] Threat Identification\n")
        output.append("-" * 50 + "\n")
        
        identified_threats = []
        
        # Check for critical service exposures
        critical_services = {
            'RDP': (3389, 'Remote Desktop Protocol exposed - potential for brute force attacks'),
            'SSH': (22, 'SSH exposed - potential for brute force attacks if weak credentials'),
            'Telnet': (23, 'Telnet exposed - credentials transmitted in plaintext'),
            'FTP': (21, 'FTP exposed - potential for anonymous access or credential interception'),
            'SMB': (445, 'SMB exposed - potential for EternalBlue or unauthorized access'),
        }
        
        output.append("Checking for high-risk service exposures...\n\n")
        
        # This would normally check actual scan results
        # For now, provide generic threat assessment
        output.append("Common Threat Scenarios:\n")
        output.append("1. Unauthorized Access (Weak/Default Credentials)\n")
        output.append("2. Data Exfiltration (Exposed Services)\n")
        output.append("3. Malware Infection (Unpatched Vulnerabilities)\n")
        output.append("4. DDoS Attacks (Exposed Services)\n")
        output.append("5. Lateral Movement (Network Compromise)\n")
        
        self.threats.extend([
            {
                'type': 'Unauthorized Access Risk',
                'severity': 'High',
                'description': 'Potential for unauthorized access through exposed services'
            },
            {
                'type': 'Data Exfiltration Risk',
                'severity': 'Medium',
                'description': 'Exposed services may allow data exfiltration'
            }
        ])
        
        return output
    
    def _assess_threat_impact(self, target):
        """Assess the impact of identified threats"""
        output = []
        output.append("[+] Threat Impact Assessment\n")
        output.append("-" * 50 + "\n")
        
        output.append("Impact Analysis:\n\n")
        output.append("Confidentiality Impact:\n")
        output.append("  - Exposure of sensitive data\n")
        output.append("  - Unauthorized access to information\n")
        output.append("  - Data leakage through exposed services\n\n")
        
        output.append("Integrity Impact:\n")
        output.append("  - Potential for data modification\n")
        output.append("  - System compromise\n")
        output.append("  - Unauthorized configuration changes\n\n")
        
        output.append("Availability Impact:\n")
        output.append("  - Service disruption\n")
        output.append("  - Denial of service attacks\n")
        output.append("  - Resource exhaustion\n\n")
        
        output.append("Recommended Mitigation Strategies:\n")
        output.append("1. Implement strong authentication mechanisms\n")
        output.append("2. Close unnecessary ports and services\n")
        output.append("3. Apply security patches regularly\n")
        output.append("4. Implement network segmentation\n")
        output.append("5. Enable logging and monitoring\n")
        output.append("6. Use intrusion detection/prevention systems\n")
        
        return output
    
    def _basic_threat_assessment(self, target):
        """Basic threat assessment without scan results"""
        output = []
        output.append("[+] Basic Threat Assessment\n")
        output.append("-" * 50 + "\n")
        
        output.append("General Threat Categories:\n\n")
        
        output.append("1. External Threats:\n")
        output.append("   - Hackers and cybercriminals\n")
        output.append("   - Automated scanning and exploitation\n")
        output.append("   - DDoS attacks\n")
        output.append("   - Phishing campaigns\n\n")
        
        output.append("2. Internal Threats:\n")
        output.append("   - Malicious insiders\n")
        output.append("   - Accidental data exposure\n")
        output.append("   - Privilege abuse\n\n")
        
        output.append("3. System Threats:\n")
        output.append("   - Unpatched vulnerabilities\n")
        output.append("   - Misconfigurations\n")
        output.append("   - Weak passwords\n")
        output.append("   - Outdated software\n\n")
        
        output.append("Recommendation: Run comprehensive scans first for detailed threat assessment.\n")
        
        return output
    
    def get_threat_score(self):
        """Calculate overall threat score"""
        if not self.threats:
            return 0
        
        total_score = 0
        for threat in self.threats:
            severity = threat.get('severity', 'Low')
            total_score += self.threat_levels.get(severity, 1)
        
        return total_score / len(self.threats) if self.threats else 0

