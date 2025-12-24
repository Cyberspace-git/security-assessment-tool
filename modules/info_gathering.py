"""
Information Gathering Module
Gathers information from various internet sources (OSINT)
"""

import socket
import subprocess
import re
import requests
import whois
from datetime import datetime
import dns.resolver
import ssl
import json


class InfoGathering:
    def __init__(self):
        self.results = {}
        
    def gather(self, target):
        """Main method to gather information about a target"""
        output = []
        output.append(f"[*] Information Gathering Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        output.append(f"[*] Target: {target}\n\n")
        
        # Determine target type
        if self._is_ip(target):
            output.extend(self._gather_ip_info(target))
        elif self._is_domain(target):
            output.extend(self._gather_domain_info(target))
        elif self._is_email(target):
            output.extend(self._gather_email_info(target))
        else:
            output.append("[!] Could not determine target type. Trying domain lookup...\n")
            try:
                ip = socket.gethostbyname(target)
                output.extend(self._gather_ip_info(ip))
            except:
                output.append("[!] Failed to resolve target\n")
        
        output.append(f"\n[*] Information Gathering Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        return "".join(output)
    
    def _is_ip(self, target):
        """Check if target is an IP address"""
        try:
            socket.inet_aton(target)
            return True
        except socket.error:
            return False
    
    def _is_domain(self, target):
        """Check if target is a domain name"""
        domain_pattern = re.compile(
            r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        )
        return bool(domain_pattern.match(target))
    
    def _is_email(self, target):
        """Check if target is an email address"""
        email_pattern = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
        return bool(email_pattern.match(target))
    
    def _gather_ip_info(self, ip):
        """Gather information about an IP address"""
        output = []
        output.append("[+] IP Address Information\n")
        output.append("-" * 50 + "\n")
        
        # Basic IP info
        output.append(f"IP Address: {ip}\n")
        
        # Reverse DNS lookup
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            output.append(f"Hostname: {hostname}\n")
        except:
            output.append("Hostname: Not found\n")
        
        # GeoIP lookup (using free API)
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
            if response.status_code == 200:
                data = response.json()
                output.append(f"Country: {data.get('country', 'Unknown')}\n")
                output.append(f"Region: {data.get('regionName', 'Unknown')}\n")
                output.append(f"City: {data.get('city', 'Unknown')}\n")
                output.append(f"ISP: {data.get('isp', 'Unknown')}\n")
                output.append(f"Organization: {data.get('org', 'Unknown')}\n")
        except:
            output.append("GeoIP: Unable to retrieve\n")
        
        output.append("\n")
        return output
    
    def _gather_domain_info(self, domain):
        """Gather information about a domain"""
        output = []
        output.append("[+] Domain Information\n")
        output.append("-" * 50 + "\n")
        
        output.append(f"Domain: {domain}\n\n")
        
        # IP Resolution
        output.append("[*] IP Resolution\n")
        try:
            ip_addresses = socket.gethostbyname_ex(domain)
            output.append(f"Primary IP: {ip_addresses[2][0]}\n")
            if len(ip_addresses[2]) > 1:
                output.append(f"Additional IPs: {', '.join(ip_addresses[2][1:])}\n")
        except Exception as e:
            output.append(f"IP Resolution failed: {str(e)}\n")
        output.append("\n")
        
        # WHOIS Information
        output.append("[*] WHOIS Information\n")
        try:
            w = whois.whois(domain)
            if w.domain_name:
                output.append(f"Domain Name: {w.domain_name}\n")
            if w.registrar:
                output.append(f"Registrar: {w.registrar}\n")
            if w.creation_date:
                output.append(f"Creation Date: {w.creation_date}\n")
            if w.expiration_date:
                output.append(f"Expiration Date: {w.expiration_date}\n")
            if w.name_servers:
                output.append(f"Name Servers: {', '.join(w.name_servers) if isinstance(w.name_servers, list) else w.name_servers}\n")
        except Exception as e:
            output.append(f"WHOIS lookup failed: {str(e)}\n")
        output.append("\n")
        
        # DNS Records
        output.append("[*] DNS Records\n")
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                for rdata in answers:
                    output.append(f"{record_type}: {rdata}\n")
            except:
                pass
        output.append("\n")
        
        # SSL Certificate Information
        output.append("[*] SSL Certificate Information\n")
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    output.append(f"Issuer: {dict(x[0] for x in cert['issuer'])}\n")
                    output.append(f"Subject: {dict(x[0] for x in cert['subject'])}\n")
                    output.append(f"Valid From: {cert['notBefore']}\n")
                    output.append(f"Valid Until: {cert['notAfter']}\n")
        except Exception as e:
            output.append(f"SSL Certificate check failed: {str(e)}\n")
        output.append("\n")
        
        # Subdomain enumeration attempt
        output.append("[*] Common Subdomain Check\n")
        common_subdomains = ['www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging']
        found_subdomains = []
        for subdomain in common_subdomains:
            try:
                full_domain = f"{subdomain}.{domain}"
                socket.gethostbyname(full_domain)
                found_subdomains.append(full_domain)
                output.append(f"Found: {full_domain}\n")
            except:
                pass
        if not found_subdomains:
            output.append("No common subdomains found\n")
        output.append("\n")
        
        return output
    
    def _gather_email_info(self, email):
        """Gather information about an email address"""
        output = []
        output.append("[+] Email Information\n")
        output.append("-" * 50 + "\n")
        
        output.append(f"Email: {email}\n")
        
        # Extract domain
        domain = email.split('@')[1]
        output.append(f"Domain: {domain}\n\n")
        
        # Gather domain info
        output.extend(self._gather_domain_info(domain))
        
        # Check if email is in breach databases (simulated)
        output.append("[*] Breach Database Check\n")
        output.append("Note: Actual breach database checks require API keys (HaveIBeenPwned, etc.)\n")
        output.append("This is a placeholder for integration with breach databases.\n\n")
        
        return output

