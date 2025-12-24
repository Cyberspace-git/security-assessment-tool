"""
Risk Analysis Module
Analyzes risks based on gathered information and assessment results
"""

from datetime import datetime
import json


class RiskAnalyzer:
    def __init__(self):
        self.risks = []
        self.risk_levels = {
            'Critical': {'score': 5, 'color': 'red'},
            'High': {'score': 4, 'color': 'orange'},
            'Medium': {'score': 3, 'color': 'yellow'},
            'Low': {'score': 2, 'color': 'green'},
            'Info': {'score': 1, 'color': 'blue'}
        }
        
    def analyze(self, results):
        """Main risk analysis method"""
        output = []
        output.append(f"[*] Risk Analysis Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        if not results or all(not v for v in results.values()):
            output.append("[!] No assessment data available. Run assessments first.\n")
            return "".join(output)
        
        output.extend(self._analyze_vulnerabilities(results))
        output.append("\n")
        output.extend(self._analyze_exposures(results))
        output.append("\n")
        output.extend(self._calculate_risk_scores(results))
        output.append("\n")
        output.extend(self._prioritize_risks())
        output.append("\n")
        output.extend(self._recommend_remediation())
        
        output.append(f"\n[*] Risk Analysis Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        return "".join(output)
    
    def _analyze_vulnerabilities(self, results):
        """Analyze vulnerabilities for risk"""
        output = []
        output.append("[+] Vulnerability Risk Analysis\n")
        output.append("-" * 50 + "\n")
        
        vulnerability_count = 0
        critical_vulns = 0
        high_vulns = 0
        
        # Analyze vulnerability assessment results
        if 'vulnerability_assessment' in results:
            for target, data in results['vulnerability_assessment'].items():
                # Handle both string and dict formats
                if isinstance(data, dict):
                    if 'vulnerabilities' in data:
                        vulnerabilities = data['vulnerabilities']
                        vulnerability_count += len(vulnerabilities)
                        for vuln in vulnerabilities:
                            severity = vuln.get('severity', '').lower()
                            if severity == 'critical':
                                critical_vulns += 1
                            elif severity == 'high':
                                high_vulns += 1
                    if 'output' in data:
                        data_str = data['output']
                    else:
                        data_str = str(data)
                else:
                    data_str = str(data)
                
                # Count vulnerabilities mentioned in text (only if structured data wasn't available)
                # Note: Only parse text if we didn't already get structured vulnerability data above
                if not isinstance(data, dict) or 'vulnerabilities' not in data:
                    # Try to extract count from text, but be more careful about it
                    if 'vulnerabilities found' in data_str.lower():
                        try:
                            count_str = data_str.split('vulnerabilities found:')[1].split()[0]
                            vulnerability_count += int(count_str)
                        except:
                            pass
                    # Only count severity keywords if we can't get structured data
                    # Avoid counting every occurrence - this was causing inflated counts
                    # The structured data approach (lines 59-67) is preferred and accurate
        
        output.append(f"Total vulnerabilities detected: {vulnerability_count}\n")
        output.append(f"Critical vulnerabilities: {critical_vulns}\n")
        output.append(f"High severity vulnerabilities: {high_vulns}\n\n")
        
        if critical_vulns > 0:
            self.risks.append({
                'type': 'Critical Vulnerabilities',
                'severity': 'Critical',
                'likelihood': 'High',
                'impact': 'Critical',
                'description': f'{critical_vulns} critical vulnerabilities require immediate attention'
            })
            output.append("[!] CRITICAL: Immediate remediation required\n")
        
        if high_vulns > 0:
            self.risks.append({
                'type': 'High Severity Vulnerabilities',
                'severity': 'High',
                'likelihood': 'High',
                'impact': 'High',
                'description': f'{high_vulns} high severity vulnerabilities need prompt attention'
            })
        
        return output
    
    def _analyze_exposures(self, results):
        """Analyze exposed services and information"""
        output = []
        output.append("[+] Exposure Risk Analysis\n")
        output.append("-" * 50 + "\n")
        
        exposed_services = 0
        
        # Analyze scanning results
        if 'scanning' in results:
            for target, data in results['scanning'].items():
                # Handle both string and dict formats
                if isinstance(data, dict):
                    if 'scan_results' in data and 'open_ports' in data['scan_results']:
                        exposed_services += len(data['scan_results']['open_ports'])
                    if 'output' in data:
                        data_str = data['output']
                    else:
                        data_str = str(data)
                else:
                    data_str = str(data)
                
                # Count open ports mentioned in text
                if 'open ports' in data_str.lower():
                    try:
                        # Try to extract open port count
                        lines = data_str.split('\n')
                        for line in lines:
                            if 'total open ports' in line.lower():
                                count_str = line.split(':')[1].strip().split()[0]
                                exposed_services += int(count_str)
                                break
                    except:
                        pass
        
        output.append(f"Exposed services detected: {exposed_services}\n\n")
        
        if exposed_services > 10:
            self.risks.append({
                'type': 'Excessive Service Exposure',
                'severity': 'Medium',
                'likelihood': 'Medium',
                'impact': 'Medium',
                'description': f'{exposed_services} exposed services increase attack surface'
            })
            output.append("[!] Large number of exposed services increases attack surface\n")
        
        # Check for information disclosure
        if 'info_gathering' in results:
            info_count = len(results['info_gathering'])
            if info_count > 0:
                output.append(f"Information disclosure risks: {info_count} target(s) with exposed information\n")
                self.risks.append({
                    'type': 'Information Disclosure',
                    'severity': 'Medium',
                    'likelihood': 'Medium',
                    'impact': 'Low',
                    'description': 'Publicly available information may aid attackers'
                })
        
        return output
    
    def _calculate_risk_scores(self, results):
        """Calculate overall risk scores"""
        output = []
        output.append("[+] Risk Score Calculation\n")
        output.append("-" * 50 + "\n")
        
        # Calculate risk score based on various factors
        risk_score = 0
        max_score = 100
        
        # Factor 1: Vulnerabilities (40 points)
        vuln_score = 0
        if 'vulnerability_assessment' in results and results['vulnerability_assessment']:
            vuln_score = min(40, len(results['vulnerability_assessment']) * 10)
        risk_score += vuln_score
        output.append(f"Vulnerability Score: {vuln_score}/40\n")
        
        # Factor 2: Exposures (30 points)
        exposure_score = 0
        if 'scanning' in results and results['scanning']:
            exposure_score = min(30, len(results['scanning']) * 10)
        risk_score += exposure_score
        output.append(f"Exposure Score: {exposure_score}/30\n")
        
        # Factor 3: Threat Level (20 points)
        threat_score = 0
        if 'threat_assessment' in results and results['threat_assessment']:
            threat_score = min(20, len(results['threat_assessment']) * 5)
        risk_score += threat_score
        output.append(f"Threat Score: {threat_score}/20\n")
        
        # Factor 4: Information Disclosure (10 points)
        info_score = 0
        if 'info_gathering' in results and results['info_gathering']:
            info_score = min(10, len(results['info_gathering']) * 2)
        risk_score += info_score
        output.append(f"Information Disclosure Score: {info_score}/10\n")
        
        output.append(f"\nTotal Risk Score: {risk_score}/{max_score}\n")
        
        # Determine risk level
        risk_percentage = (risk_score / max_score) * 100
        if risk_percentage >= 80:
            risk_level = "CRITICAL"
        elif risk_percentage >= 60:
            risk_level = "HIGH"
        elif risk_percentage >= 40:
            risk_level = "MEDIUM"
        elif risk_percentage >= 20:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"
        
        output.append(f"Overall Risk Level: {risk_level}\n")
        
        self.overall_risk_score = risk_score
        self.overall_risk_level = risk_level
        
        return output
    
    def _prioritize_risks(self):
        """Prioritize identified risks"""
        output = []
        output.append("[+] Risk Prioritization\n")
        output.append("-" * 50 + "\n")
        
        if not self.risks:
            output.append("No specific risks identified in current data.\n")
            output.append("Run comprehensive assessments for detailed risk prioritization.\n")
            return output
        
        # Sort risks by severity
        sorted_risks = sorted(
            self.risks,
            key=lambda x: self.risk_levels.get(x.get('severity', 'Low'), {}).get('score', 1),
            reverse=True
        )
        
        output.append("Prioritized Risks:\n\n")
        for i, risk in enumerate(sorted_risks[:10], 1):  # Top 10 risks
            severity = risk.get('severity', 'Unknown')
            risk_type = risk.get('type', 'Unknown')
            description = risk.get('description', 'No description')
            
            output.append(f"{i}. [{severity}] {risk_type}\n")
            output.append(f"   {description}\n\n")
        
        return output
    
    def _recommend_remediation(self):
        """Provide remediation recommendations"""
        output = []
        output.append("[+] Remediation Recommendations\n")
        output.append("-" * 50 + "\n")
        
        output.append("General Recommendations:\n\n")
        output.append("1. Immediate Actions (Critical/High Risks):\n")
        output.append("   - Patch critical vulnerabilities immediately\n")
        output.append("   - Disable or secure exposed services\n")
        output.append("   - Change default credentials\n")
        output.append("   - Implement network segmentation\n\n")
        
        output.append("2. Short-term Actions (Medium Risks):\n")
        output.append("   - Apply security patches regularly\n")
        output.append("   - Implement security monitoring\n")
        output.append("   - Conduct regular security audits\n")
        output.append("   - Enforce strong password policies\n\n")
        
        output.append("3. Long-term Actions (All Risks):\n")
        output.append("   - Establish security policies and procedures\n")
        output.append("   - Implement security awareness training\n")
        output.append("   - Set up incident response procedures\n")
        output.append("   - Regular vulnerability assessments\n")
        output.append("   - Implement defense-in-depth strategies\n\n")
        
        output.append("4. Continuous Improvement:\n")
        output.append("   - Regular security assessments\n")
        output.append("   - Threat intelligence integration\n")
        output.append("   - Security metrics and reporting\n")
        output.append("   - Compliance monitoring\n")
        
        return output

