"""
Main entry point for Security Assessment Tool
A comprehensive Windows-based security assessment application
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
from datetime import datetime
import os
import sys

# Add the parent directory to the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.info_gathering import InfoGathering
from modules.scanner import NetworkScanner
from modules.enumeration import EnumerationModule
from modules.vulnerability_assessment import VulnerabilityAssessment
from modules.threat_assessment import ThreatAssessment
from modules.risk_analysis import RiskAnalyzer
from modules.report_generator import ReportGenerator


class SecurityAssessmentTool:
    def __init__(self, root):
        self.root = root
        self.root.title("CyberSpace Security Analyzer")
        self.root.geometry("1200x800")
        self.root.configure(bg='#2b2b2b')
        
        # Initialize modules
        self.info_gathering = InfoGathering()
        self.scanner = NetworkScanner()
        self.enumeration = EnumerationModule()
        self.vulnerability_assessment = VulnerabilityAssessment()
        self.threat_assessment = ThreatAssessment()
        self.risk_analyzer = RiskAnalyzer()
        self.report_generator = ReportGenerator()
        
        # Results storage
        self.results = {
            'info_gathering': {},
            'scanning': {},
            'enumeration': {},
            'vulnerability_assessment': {},
            'threat_assessment': {},
            'risk_analysis': {}
        }
        
        self.setup_ui()
        
    def setup_ui(self):
        """Setup the user interface"""
        # Style configuration
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('TNotebook', background='#2b2b2b', borderwidth=0)
        style.configure('TNotebook.Tab', background='#3d3d3d', foreground='white', padding=[20, 10])
        style.map('TNotebook.Tab', background=[('selected', '#0078d4')])
        
        # Main container
        main_frame = tk.Frame(self.root, bg='#2b2b2b')
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Title
        title_label = tk.Label(
            main_frame, 
            text="Security Assessment Tool", 
            font=('Arial', 20, 'bold'),
            bg='#2b2b2b',
            fg='#0078d4'
        )
        title_label.pack(pady=(0, 20))
        
        # Notebook for tabs
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Create tabs
        self.create_info_gathering_tab()
        self.create_scanning_tab()
        self.create_enumeration_tab()
        self.create_vulnerability_tab()
        self.create_threat_tab()
        self.create_risk_analysis_tab()
        self.create_report_tab()
        
        # Status bar
        self.status_bar = tk.Label(
            main_frame,
            text="Ready",
            bd=1,
            relief=tk.SUNKEN,
            anchor=tk.W,
            bg='#3d3d3d',
            fg='white'
        )
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
    def create_info_gathering_tab(self):
        """Information Gathering Tab"""
        frame = tk.Frame(self.notebook, bg='#2b2b2b')
        self.notebook.add(frame, text="Information Gathering")
        
        # Input section
        input_frame = tk.Frame(frame, bg='#2b2b2b')
        input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(input_frame, text="Target (Domain/IP/Email):", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.info_target_entry = tk.Entry(input_frame, width=40, font=('Arial', 10))
        self.info_target_entry.pack(side=tk.LEFT, padx=5)
        
        self.info_gather_btn = tk.Button(
            input_frame,
            text="Gather Information",
            command=self.run_info_gathering,
            bg='#0078d4',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=5
        )
        self.info_gather_btn.pack(side=tk.LEFT, padx=10)
        
        # Results section
        results_frame = tk.Frame(frame, bg='#2b2b2b')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.info_results = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#d4d4d4',
            font=('Consolas', 10),
            insertbackground='white'
        )
        self.info_results.pack(fill=tk.BOTH, expand=True)
        
    def create_scanning_tab(self):
        """Scanning Tab"""
        frame = tk.Frame(self.notebook, bg='#2b2b2b')
        self.notebook.add(frame, text="Scanning")
        
        # Input section
        input_frame = tk.Frame(frame, bg='#2b2b2b')
        input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Target input
        target_frame = tk.Frame(input_frame, bg='#2b2b2b')
        target_frame.pack(fill=tk.X, pady=5)
        tk.Label(target_frame, text="Target IP/Network:", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.scan_target_entry = tk.Entry(target_frame, width=30, font=('Arial', 10))
        self.scan_target_entry.pack(side=tk.LEFT, padx=5)
        
        # Scan type
        scan_type_frame = tk.Frame(input_frame, bg='#2b2b2b')
        scan_type_frame.pack(fill=tk.X, pady=5)
        tk.Label(scan_type_frame, text="Scan Type:", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.scan_type_var = tk.StringVar(value="Port Scan")
        scan_types = ["Port Scan", "Network Scan", "Vulnerability Scan", "Full Scan"]
        for scan_type in scan_types:
            tk.Radiobutton(
                scan_type_frame,
                text=scan_type,
                variable=self.scan_type_var,
                value=scan_type,
                bg='#2b2b2b',
                fg='white',
                selectcolor='#0078d4',
                font=('Arial', 9)
            ).pack(side=tk.LEFT, padx=10)
        
        # Port range
        port_frame = tk.Frame(input_frame, bg='#2b2b2b')
        port_frame.pack(fill=tk.X, pady=5)
        tk.Label(port_frame, text="Port Range (e.g., 1-1000):", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.port_range_entry = tk.Entry(port_frame, width=30, font=('Arial', 10))
        self.port_range_entry.insert(0, "1-1000")
        self.port_range_entry.pack(side=tk.LEFT, padx=5)
        
        self.scan_btn = tk.Button(
            input_frame,
            text="Start Scan",
            command=self.run_scanning,
            bg='#0078d4',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=5
        )
        self.scan_btn.pack(pady=10)
        
        # Results section
        results_frame = tk.Frame(frame, bg='#2b2b2b')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.scan_results = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#d4d4d4',
            font=('Consolas', 10),
            insertbackground='white'
        )
        self.scan_results.pack(fill=tk.BOTH, expand=True)
        
    def create_enumeration_tab(self):
        """Enumeration Tab"""
        frame = tk.Frame(self.notebook, bg='#2b2b2b')
        self.notebook.add(frame, text="Enumeration")
        
        # Input section
        input_frame = tk.Frame(frame, bg='#2b2b2b')
        input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(input_frame, text="Target:", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.enum_target_entry = tk.Entry(input_frame, width=40, font=('Arial', 10))
        self.enum_target_entry.pack(side=tk.LEFT, padx=5)
        
        enum_type_frame = tk.Frame(input_frame, bg='#2b2b2b')
        enum_type_frame.pack(fill=tk.X, pady=10)
        tk.Label(enum_type_frame, text="Enumeration Type:", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.enum_type_var = tk.StringVar(value="Service Enumeration")
        enum_types = ["Service Enumeration", "User Enumeration", "DNS Enumeration", "SMB Enumeration"]
        for enum_type in enum_types:
            tk.Radiobutton(
                enum_type_frame,
                text=enum_type,
                variable=self.enum_type_var,
                value=enum_type,
                bg='#2b2b2b',
                fg='white',
                selectcolor='#0078d4',
                font=('Arial', 9)
            ).pack(side=tk.LEFT, padx=10)
        
        self.enum_btn = tk.Button(
            input_frame,
            text="Start Enumeration",
            command=self.run_enumeration,
            bg='#0078d4',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=5
        )
        self.enum_btn.pack(pady=10)
        
        # Results section
        results_frame = tk.Frame(frame, bg='#2b2b2b')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.enum_results = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#d4d4d4',
            font=('Consolas', 10),
            insertbackground='white'
        )
        self.enum_results.pack(fill=tk.BOTH, expand=True)
        
    def create_vulnerability_tab(self):
        """Vulnerability Assessment Tab"""
        frame = tk.Frame(self.notebook, bg='#2b2b2b')
        self.notebook.add(frame, text="Vulnerability Assessment")
        
        input_frame = tk.Frame(frame, bg='#2b2b2b')
        input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(input_frame, text="Target:", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.vuln_target_entry = tk.Entry(input_frame, width=40, font=('Arial', 10))
        self.vuln_target_entry.pack(side=tk.LEFT, padx=5)
        
        self.vuln_btn = tk.Button(
            input_frame,
            text="Assess Vulnerabilities",
            command=self.run_vulnerability_assessment,
            bg='#0078d4',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=5
        )
        self.vuln_btn.pack(side=tk.LEFT, padx=10)
        
        results_frame = tk.Frame(frame, bg='#2b2b2b')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.vuln_results = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#d4d4d4',
            font=('Consolas', 10),
            insertbackground='white'
        )
        self.vuln_results.pack(fill=tk.BOTH, expand=True)
        
    def create_threat_tab(self):
        """Threat Assessment Tab"""
        frame = tk.Frame(self.notebook, bg='#2b2b2b')
        self.notebook.add(frame, text="Threat Assessment")
        
        input_frame = tk.Frame(frame, bg='#2b2b2b')
        input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(input_frame, text="Target/Asset:", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.threat_target_entry = tk.Entry(input_frame, width=40, font=('Arial', 10))
        self.threat_target_entry.pack(side=tk.LEFT, padx=5)
        
        self.threat_btn = tk.Button(
            input_frame,
            text="Assess Threats",
            command=self.run_threat_assessment,
            bg='#0078d4',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=5
        )
        self.threat_btn.pack(side=tk.LEFT, padx=10)
        
        results_frame = tk.Frame(frame, bg='#2b2b2b')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.threat_results = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#d4d4d4',
            font=('Consolas', 10),
            insertbackground='white'
        )
        self.threat_results.pack(fill=tk.BOTH, expand=True)
        
    def create_risk_analysis_tab(self):
        """Risk Analysis Tab"""
        frame = tk.Frame(self.notebook, bg='#2b2b2b')
        self.notebook.add(frame, text="Risk Analysis")
        
        input_frame = tk.Frame(frame, bg='#2b2b2b')
        input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.risk_btn = tk.Button(
            input_frame,
            text="Analyze Risks",
            command=self.run_risk_analysis,
            bg='#0078d4',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=5
        )
        self.risk_btn.pack(side=tk.LEFT, padx=10)
        
        results_frame = tk.Frame(frame, bg='#2b2b2b')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.risk_results = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#d4d4d4',
            font=('Consolas', 10),
            insertbackground='white'
        )
        self.risk_results.pack(fill=tk.BOTH, expand=True)
        
    def create_report_tab(self):
        """Report Generation Tab"""
        frame = tk.Frame(self.notebook, bg='#2b2b2b')
        self.notebook.add(frame, text="Reports")
        
        input_frame = tk.Frame(frame, bg='#2b2b2b')
        input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        report_type_frame = tk.Frame(input_frame, bg='#2b2b2b')
        report_type_frame.pack(pady=10)
        tk.Label(report_type_frame, text="Report Format:", bg='#2b2b2b', fg='white', font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.report_type_var = tk.StringVar(value="PDF")
        report_types = ["PDF", "HTML", "TXT", "JSON"]
        for report_type in report_types:
            tk.Radiobutton(
                report_type_frame,
                text=report_type,
                variable=self.report_type_var,
                value=report_type,
                bg='#2b2b2b',
                fg='white',
                selectcolor='#0078d4',
                font=('Arial', 9)
            ).pack(side=tk.LEFT, padx=10)
        
        self.report_btn = tk.Button(
            input_frame,
            text="Generate Report",
            command=self.generate_report,
            bg='#28a745',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=5
        )
        self.report_btn.pack(pady=10)
        
        results_frame = tk.Frame(frame, bg='#2b2b2b')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.report_results = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#d4d4d4',
            font=('Consolas', 10),
            insertbackground='white'
        )
        self.report_results.pack(fill=tk.BOTH, expand=True)
        
    def update_status(self, message):
        """Update status bar"""
        self.status_bar.config(text=message)
        self.root.update_idletasks()
        
    def run_info_gathering(self):
        """Run information gathering in a separate thread"""
        target = self.info_target_entry.get().strip()
        if not target:
            messagebox.showwarning("Warning", "Please enter a target")
            return
            
        def gather():
            self.info_gather_btn.config(state=tk.DISABLED)
            self.update_status("Gathering information...")
            try:
                self.info_results.delete(1.0, tk.END)
                self.info_results.insert(tk.END, f"Starting information gathering for: {target}\n")
                self.info_results.insert(tk.END, "=" * 60 + "\n\n")
                
                result = self.info_gathering.gather(target)
                self.results['info_gathering'][target] = result
                
                self.info_results.insert(tk.END, result)
                self.update_status("Information gathering completed")
            except Exception as e:
                self.info_results.insert(tk.END, f"\nError: {str(e)}\n")
                self.update_status("Error occurred")
            finally:
                self.info_gather_btn.config(state=tk.NORMAL)
                
        threading.Thread(target=gather, daemon=True).start()
        
    def run_scanning(self):
        """Run scanning in a separate thread"""
        target = self.scan_target_entry.get().strip()
        scan_type = self.scan_type_var.get()
        port_range = self.port_range_entry.get().strip()
        
        if not target:
            messagebox.showwarning("Warning", "Please enter a target")
            return
            
        def scan():
            self.scan_btn.config(state=tk.DISABLED)
            self.update_status(f"Running {scan_type}...")
            try:
                self.scan_results.delete(1.0, tk.END)
                self.scan_results.insert(tk.END, f"Starting {scan_type} for: {target}\n")
                self.scan_results.insert(tk.END, "=" * 60 + "\n\n")
                
                result = self.scanner.scan(target, scan_type, port_range)
                self.results['scanning'][target] = {
                    'output': result,
                    'scan_results': getattr(self.scanner, 'scan_results', {})
                }
                
                self.scan_results.insert(tk.END, result)
                self.update_status(f"{scan_type} completed")
            except Exception as e:
                self.scan_results.insert(tk.END, f"\nError: {str(e)}\n")
                self.update_status("Error occurred")
            finally:
                self.scan_btn.config(state=tk.NORMAL)
                
        threading.Thread(target=scan, daemon=True).start()
        
    def run_enumeration(self):
        """Run enumeration in a separate thread"""
        target = self.enum_target_entry.get().strip()
        enum_type = self.enum_type_var.get()
        
        if not target:
            messagebox.showwarning("Warning", "Please enter a target")
            return
            
        def enumerate():
            self.enum_btn.config(state=tk.DISABLED)
            self.update_status(f"Running {enum_type}...")
            try:
                self.enum_results.delete(1.0, tk.END)
                self.enum_results.insert(tk.END, f"Starting {enum_type} for: {target}\n")
                self.enum_results.insert(tk.END, "=" * 60 + "\n\n")
                
                result = self.enumeration.enumerate(target, enum_type)
                self.results['enumeration'][target] = result
                
                self.enum_results.insert(tk.END, result)
                self.update_status(f"{enum_type} completed")
            except Exception as e:
                self.enum_results.insert(tk.END, f"\nError: {str(e)}\n")
                self.update_status("Error occurred")
            finally:
                self.enum_btn.config(state=tk.NORMAL)
                
        threading.Thread(target=enumerate, daemon=True).start()
        
    def run_vulnerability_assessment(self):
        """Run vulnerability assessment in a separate thread"""
        target = self.vuln_target_entry.get().strip()
        
        if not target:
            messagebox.showwarning("Warning", "Please enter a target")
            return
            
        def assess():
            self.vuln_btn.config(state=tk.DISABLED)
            self.update_status("Assessing vulnerabilities...")
            try:
                self.vuln_results.delete(1.0, tk.END)
                self.vuln_results.insert(tk.END, f"Starting vulnerability assessment for: {target}\n")
                self.vuln_results.insert(tk.END, "=" * 60 + "\n\n")
                
                result = self.vulnerability_assessment.assess(target)
                self.results['vulnerability_assessment'][target] = {
                    'output': result,
                    'vulnerabilities': getattr(self.vulnerability_assessment, 'vulnerabilities', [])
                }
                
                self.vuln_results.insert(tk.END, result)
                self.update_status("Vulnerability assessment completed")
            except Exception as e:
                self.vuln_results.insert(tk.END, f"\nError: {str(e)}\n")
                self.update_status("Error occurred")
            finally:
                self.vuln_btn.config(state=tk.NORMAL)
                
        threading.Thread(target=assess, daemon=True).start()
        
    def run_threat_assessment(self):
        """Run threat assessment in a separate thread"""
        target = self.threat_target_entry.get().strip()
        
        if not target:
            messagebox.showwarning("Warning", "Please enter a target")
            return
            
        def assess():
            self.threat_btn.config(state=tk.DISABLED)
            self.update_status("Assessing threats...")
            try:
                self.threat_results.delete(1.0, tk.END)
                self.threat_results.insert(tk.END, f"Starting threat assessment for: {target}\n")
                self.threat_results.insert(tk.END, "=" * 60 + "\n\n")
                
                result = self.threat_assessment.assess(target, self.results)
                self.results['threat_assessment'][target] = result
                
                self.threat_results.insert(tk.END, result)
                self.update_status("Threat assessment completed")
            except Exception as e:
                self.threat_results.insert(tk.END, f"\nError: {str(e)}\n")
                self.update_status("Error occurred")
            finally:
                self.threat_btn.config(state=tk.NORMAL)
                
        threading.Thread(target=assess, daemon=True).start()
        
    def run_risk_analysis(self):
        """Run risk analysis in a separate thread"""
        def analyze():
            self.risk_btn.config(state=tk.DISABLED)
            self.update_status("Analyzing risks...")
            try:
                self.risk_results.delete(1.0, tk.END)
                self.risk_results.insert(tk.END, "Starting risk analysis based on collected data...\n")
                self.risk_results.insert(tk.END, "=" * 60 + "\n\n")
                
                result = self.risk_analyzer.analyze(self.results)
                self.results['risk_analysis'] = result
                
                self.risk_results.insert(tk.END, result)
                self.update_status("Risk analysis completed")
            except Exception as e:
                self.risk_results.insert(tk.END, f"\nError: {str(e)}\n")
                self.update_status("Error occurred")
            finally:
                self.risk_btn.config(state=tk.NORMAL)
                
        threading.Thread(target=analyze, daemon=True).start()
        
    def generate_report(self):
        """Generate report in a separate thread"""
        report_type = self.report_type_var.get()
        
        def generate():
            self.report_btn.config(state=tk.DISABLED)
            self.update_status(f"Generating {report_type} report...")
            try:
                self.report_results.delete(1.0, tk.END)
                self.report_results.insert(tk.END, f"Generating {report_type} report...\n")
                
                report_path = self.report_generator.generate(self.results, report_type)
                
                self.report_results.insert(tk.END, f"\nReport generated successfully!\n")
                self.report_results.insert(tk.END, f"Location: {report_path}\n")
                self.update_status(f"Report generated: {report_path}")
                
                messagebox.showinfo("Success", f"Report generated successfully!\nLocation: {report_path}")
            except Exception as e:
                self.report_results.insert(tk.END, f"\nError: {str(e)}\n")
                self.update_status("Error occurred")
                messagebox.showerror("Error", f"Failed to generate report: {str(e)}")
            finally:
                self.report_btn.config(state=tk.NORMAL)
                
        threading.Thread(target=generate, daemon=True).start()


def main():
    root = tk.Tk()
    app = SecurityAssessmentTool(root)
    root.mainloop()


if __name__ == "__main__":
    main()
