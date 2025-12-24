"""
Network and Port Scanning Module
Performs network scanning, port scanning, and vulnerability scanning
"""

import socket
import subprocess
import ipaddress
import threading
import queue
from datetime import datetime
import time
import ssl
import requests


class NetworkScanner:
    def __init__(self):
        self.open_ports = []
        self.scan_results = {}
        
    def scan(self, target, scan_type="Port Scan", port_range="1-1000"):
        """Main scanning method"""
        output = []
        output.append(f"[*] Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        output.append(f"[*] Target: {target}\n")
        output.append(f"[*] Scan Type: {scan_type}\n")
        output.append(f"[*] Port Range: {port_range}\n\n")
        
        if scan_type == "Port Scan":
            output.extend(self._port_scan(target, port_range))
        elif scan_type == "Network Scan":
            output.extend(self._network_scan(target))
        elif scan_type == "Vulnerability Scan":
            output.extend(self._vulnerability_scan(target, port_range))
        elif scan_type == "Full Scan":
            output.extend(self._port_scan(target, port_range))
            output.append("\n")
            output.extend(self._vulnerability_scan(target, port_range))
        
        output.append(f"\n[*] Scan Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        return "".join(output)
    
    def _parse_port_range(self, port_range):
        """Parse port range string into list of ports"""
        ports = []
        if '-' in port_range:
            parts = port_range.split('-')
            if len(parts) != 2:
                raise ValueError(f"Invalid port range format: '{port_range}'. Expected format: 'start-end' (e.g., '1-1000')")
            try:
                start = int(parts[0].strip())
                end = int(parts[1].strip())
                if start > end:
                    raise ValueError(f"Invalid port range: start port ({start}) must be less than or equal to end port ({end})")
                ports = list(range(start, end + 1))
            except ValueError as e:
                raise ValueError(f"Invalid port range format: '{port_range}'. {str(e)}")
        elif ',' in port_range:
            try:
                ports = [int(p.strip()) for p in port_range.split(',')]
            except ValueError:
                raise ValueError(f"Invalid port list format: '{port_range}'. All values must be integers.")
        else:
            try:
                ports = [int(port_range.strip())]
            except ValueError:
                raise ValueError(f"Invalid port format: '{port_range}'. Must be an integer.")
        return ports
    
    def _port_scan(self, target, port_range):
        """Perform port scanning"""
        output = []
        output.append("[+] Port Scanning\n")
        output.append("-" * 50 + "\n")
        
        ports = self._parse_port_range(port_range)
        open_ports = []
        
        output.append(f"Scanning {len(ports)} ports...\n\n")
        
        # Check if target is IP or domain
        try:
            target_ip = socket.gethostbyname(target)
        except:
            target_ip = target
        
        # Multi-threaded port scanning
        port_queue = queue.Queue()
        results_queue = queue.Queue()
        
        for port in ports:
            port_queue.put(port)
        
        def scan_port():
            while True:
                try:
                    port = port_queue.get(timeout=1)
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.5)
                    result = sock.connect_ex((target_ip, port))
                    if result == 0:
                        service = self._get_service_name(port)
                        results_queue.put((port, service, "open"))
                    sock.close()
                    port_queue.task_done()
                except:
                    break
        
        # Start threads
        threads = []
        for _ in range(100):  # 100 concurrent threads
            t = threading.Thread(target=scan_port)
            t.daemon = True
            t.start()
            threads.append(t)
        
        port_queue.join()
        time.sleep(1)  # Wait for remaining results
        
        # Collect results
        while not results_queue.empty():
            port, service, status = results_queue.get()
            open_ports.append((port, service))
            output.append(f"Port {port:5d}: {status.upper():5s} - {service}\n")
        
        if not open_ports:
            output.append("No open ports found\n")
        else:
            output.append(f"\nTotal open ports: {len(open_ports)}\n")
        
        self.scan_results['open_ports'] = open_ports
        self.scan_results['output'] = "".join(output)
        return output
    
    def _network_scan(self, target):
        """Perform network scanning (ping sweep)"""
        output = []
        output.append("[+] Network Scanning\n")
        output.append("-" * 50 + "\n")
        
        try:
            # Try to interpret as network range
            if '/' in target:
                network = ipaddress.ip_network(target, strict=False)
                output.append(f"Scanning network: {network}\n")
                output.append(f"Total hosts: {network.num_addresses}\n\n")
                
                active_hosts = []
                for ip in list(network.hosts())[:254]:  # Limit to first 254 hosts
                    if self._ping_host(str(ip)):
                        active_hosts.append(str(ip))
                        output.append(f"Active: {ip}\n")
                
                output.append(f"\nTotal active hosts: {len(active_hosts)}\n")
            else:
                # Single host ping
                output.append(f"Pinging {target}...\n")
                if self._ping_host(target):
                    output.append(f"{target} is UP\n")
                else:
                    output.append(f"{target} is DOWN\n")
        except Exception as e:
            output.append(f"Network scan error: {str(e)}\n")
        
        return output
    
    def _vulnerability_scan(self, target, port_range):
        """Perform basic vulnerability scanning"""
        output = []
        output.append("[+] Vulnerability Scanning\n")
        output.append("-" * 50 + "\n")
        
        # Basic vulnerability checks
        vulnerabilities = []
        
        # Check for common vulnerable ports
        ports = self._parse_port_range(port_range)
        common_vuln_ports = {
            21: "FTP - Check for anonymous login",
            23: "Telnet - Insecure protocol",
            80: "HTTP - Check for default credentials",
            135: "RPC - Potential MS-RPC vulnerability",
            139: "NetBIOS - Check for SMB vulnerabilities",
            445: "SMB - Check for EternalBlue/MS17-010",
            1433: "MSSQL - Check for weak passwords",
            3389: "RDP - Check for BlueKeep vulnerability",
            5432: "PostgreSQL - Check for authentication bypass",
        }
        
        output.append("Checking for common vulnerabilities...\n\n")
        
        for port, description in common_vuln_ports.items():
            if port in ports:
                if self._check_port_open(target, port):
                    vulnerabilities.append((port, description))
                    output.append(f"[!] Port {port} is open: {description}\n")
        
        # Check for SSL/TLS vulnerabilities
        output.append("\n[*] SSL/TLS Check\n")
        try:
            context = ssl.create_default_context()
            with socket.create_connection((target, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    output.append(f"SSL Version: {ssock.version()}\n")
                    cipher = ssock.cipher()
                    if cipher:
                        output.append(f"Cipher: {cipher[0]}\n")
        except:
            try:
                # Try port 80
                response = requests.get(f"http://{target}", timeout=5)
                output.append(f"HTTP Server: {response.headers.get('Server', 'Unknown')}\n")
            except:
                pass
        
        if not vulnerabilities:
            output.append("\nNo obvious vulnerabilities detected in scanned ports.\n")
        
        self.scan_results['vulnerabilities'] = vulnerabilities
        return output
    
    def _ping_host(self, host):
        """Ping a host to check if it's alive"""
        try:
            # Windows ping
            result = subprocess.run(
                ['ping', '-n', '1', '-w', '1000', host],
                capture_output=True,
                timeout=2
            )
            return result.returncode == 0
        except:
            return False
    
    def _check_port_open(self, target, port):
        """Check if a specific port is open"""
        try:
            target_ip = socket.gethostbyname(target)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((target_ip, port))
            sock.close()
            return result == 0
        except:
            return False
    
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

