"""
Enumeration Module
Performs various enumeration tasks (services, users, DNS, SMB, etc.)
"""

import socket
import subprocess
import re
from datetime import datetime
import dns.resolver


class EnumerationModule:
    def __init__(self):
        self.enumeration_results = {}
        
    def enumerate(self, target, enum_type="Service Enumeration"):
        """Main enumeration method"""
        output = []
        output.append(f"[*] Enumeration Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        output.append(f"[*] Target: {target}\n")
        output.append(f"[*] Enumeration Type: {enum_type}\n\n")
        
        if enum_type == "Service Enumeration":
            output.extend(self._service_enumeration(target))
        elif enum_type == "User Enumeration":
            output.extend(self._user_enumeration(target))
        elif enum_type == "DNS Enumeration":
            output.extend(self._dns_enumeration(target))
        elif enum_type == "SMB Enumeration":
            output.extend(self._smb_enumeration(target))
        
        output.append(f"\n[*] Enumeration Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        return "".join(output)
    
    def _service_enumeration(self, target):
        """Enumerate services running on target"""
        output = []
        output.append("[+] Service Enumeration\n")
        output.append("-" * 50 + "\n")
        
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 8080]
        services_found = []
        
        for port in common_ports:
            try:
                target_ip = socket.gethostbyname(target)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((target_ip, port))
                if result == 0:
                    banner = self._grab_banner(target_ip, port)
                    service_info = f"Port {port}: {self._get_service_name(port)}"
                    if banner:
                        service_info += f" - {banner[:50]}"
                    services_found.append(service_info)
                    output.append(f"{service_info}\n")
                sock.close()
            except:
                pass
        
        if not services_found:
            output.append("No common services found\n")
        
        return output
    
    def _user_enumeration(self, target):
        """Attempt user enumeration (SMTP, SMB, etc.)"""
        output = []
        output.append("[+] User Enumeration\n")
        output.append("-" * 50 + "\n")
        
        output.append("User enumeration attempts:\n\n")
        
        # SMTP User Enumeration
        output.append("[*] SMTP User Enumeration (VRFY/EXPN)\n")
        try:
            target_ip = socket.gethostbyname(target)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target_ip, 25))
            response = sock.recv(1024).decode()
            output.append(f"SMTP Banner: {response.strip()}\n")
            
            # Test common usernames
            test_users = ['admin', 'administrator', 'root', 'test', 'guest']
            for user in test_users:
                sock.send(f"VRFY {user}\r\n".encode())
                response = sock.recv(1024).decode()
                if "250" in response or "252" in response:
                    output.append(f"Found user: {user}\n")
            
            sock.close()
        except Exception as e:
            output.append(f"SMTP enumeration failed: {str(e)}\n")
        
        output.append("\nNote: Actual user enumeration may require different techniques\n")
        output.append("depending on the service and configuration.\n")
        
        return output
    
    def _dns_enumeration(self, target):
        """DNS enumeration and zone transfer attempts"""
        output = []
        output.append("[+] DNS Enumeration\n")
        output.append("-" * 50 + "\n")
        
        # Get name servers
        output.append("[*] Name Servers\n")
        try:
            answers = dns.resolver.resolve(target, 'NS')
            name_servers = [str(rdata) for rdata in answers]
            for ns in name_servers:
                output.append(f"NS: {ns}\n")
        except Exception as e:
            output.append(f"NS lookup failed: {str(e)}\n")
        
        output.append("\n")
        
        # DNS Zone Transfer Attempt
        output.append("[*] DNS Zone Transfer Attempt\n")
        try:
            answers = dns.resolver.resolve(target, 'NS')
            for ns_record in answers:
                ns = str(ns_record).strip('.')
                try:
                    import dns.query
                    import dns.zone
                    zone = dns.zone.from_xfr(dns.query.xfr(str(ns), target))
                    output.append(f"Zone transfer successful from {ns}!\n")
                    for name, node in zone.nodes.items():
                        for rdataset in node.rdatasets:
                            output.append(f"{name}: {rdataset}\n")
                except:
                    output.append(f"Zone transfer failed from {ns} (expected - zone transfers are usually restricted)\n")
        except Exception as e:
            output.append(f"Zone transfer attempt failed: {str(e)}\n")
        
        output.append("\n")
        
        # Common subdomain enumeration
        output.append("[*] Subdomain Enumeration\n")
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging',
            'blog', 'shop', 'api', 'secure', 'vpn', 'remote', 'portal'
        ]
        found_subdomains = []
        for subdomain in common_subdomains:
            try:
                full_domain = f"{subdomain}.{target}"
                ip = socket.gethostbyname(full_domain)
                found_subdomains.append((full_domain, ip))
                output.append(f"{full_domain} -> {ip}\n")
            except:
                pass
        
        if not found_subdomains:
            output.append("No common subdomains found\n")
        
        return output
    
    def _smb_enumeration(self, target):
        """SMB enumeration"""
        output = []
        output.append("[+] SMB Enumeration\n")
        output.append("-" * 50 + "\n")
        
        try:
            target_ip = socket.gethostbyname(target)
            
            # Check if SMB is accessible
            output.append("[*] SMB Service Check\n")
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex((target_ip, 445))
            if result == 0:
                output.append("SMB service is accessible on port 445\n")
                sock.close()
                
                # Try to list shares (requires smbprotocol or impacket)
                output.append("\n[*] Share Enumeration\n")
                output.append("Note: Full SMB enumeration requires smbprotocol library.\n")
                output.append("Attempting basic enumeration...\n")
                
                # Use net view command on Windows
                try:
                    result = subprocess.run(
                        ['net', 'view', f'\\\\{target_ip}'],
                        capture_output=True,
                        timeout=10
                    )
                    if result.returncode == 0:
                        output.append(result.stdout.decode('utf-8', errors='ignore'))
                    else:
                        output.append("Unable to enumerate shares (access denied or service unavailable)\n")
                except Exception as e:
                    output.append(f"Share enumeration failed: {str(e)}\n")
            else:
                output.append("SMB service not accessible on port 445\n")
        except Exception as e:
            output.append(f"SMB enumeration failed: {str(e)}\n")
        
        return output
    
    def _grab_banner(self, target_ip, port):
        """Grab service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((target_ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            return banner
        except:
            return None
    
    def _get_service_name(self, port):
        """Get service name for a port"""
        common_ports = {
            20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet",
            25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
            143: "IMAP", 443: "HTTPS", 445: "SMB", 3389: "RDP",
            5432: "PostgreSQL", 3306: "MySQL", 1433: "MSSQL",
            8080: "HTTP Proxy", 8443: "HTTPS Alt"
        }
        return common_ports.get(port, "Unknown")

