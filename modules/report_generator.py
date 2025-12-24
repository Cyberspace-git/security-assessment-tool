"""
Report Generation Module
Generates reports in various formats (PDF, HTML, TXT, JSON)
"""

import os
import json
from datetime import datetime
from pathlib import Path


class ReportGenerator:
    def __init__(self):
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)
        
    def generate(self, results, report_type="PDF"):
        """Generate report in specified format"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if report_type == "PDF":
            return self._generate_pdf_report(results, timestamp)
        elif report_type == "HTML":
            return self._generate_html_report(results, timestamp)
        elif report_type == "TXT":
            return self._generate_txt_report(results, timestamp)
        elif report_type == "JSON":
            return self._generate_json_report(results, timestamp)
        else:
            raise ValueError(f"Unsupported report type: {report_type}")
    
    def _generate_pdf_report(self, results, timestamp):
        """Generate PDF report"""
        try:
            from reportlab.lib.pagesizes import letter, A4
            from reportlab.lib import colors
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle
            from reportlab.lib.units import inch
            
            filename = self.reports_dir / f"security_report_{timestamp}.pdf"
            
            doc = SimpleDocTemplate(str(filename), pagesize=A4)
            story = []
            styles = getSampleStyleSheet()
            
            # Title
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontSize=24,
                textColor=colors.HexColor('#0078d4'),
                spaceAfter=30,
                alignment=1
            )
            story.append(Paragraph("Security Assessment Report", title_style))
            story.append(Spacer(1, 0.2*inch))
            
            # Meta information
            meta_style = styles['Normal']
            story.append(Paragraph(f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", meta_style))
            story.append(Spacer(1, 0.3*inch))
            
            # Executive Summary
            story.append(Paragraph("<b>Executive Summary</b>", styles['Heading2']))
            story.append(Paragraph("This report contains the results of comprehensive security assessments including information gathering, scanning, enumeration, vulnerability assessment, threat assessment, and risk analysis.", styles['Normal']))
            story.append(Spacer(1, 0.2*inch))
            
            # Results sections
            sections = [
                ('Information Gathering', 'info_gathering'),
                ('Scanning', 'scanning'),
                ('Enumeration', 'enumeration'),
                ('Vulnerability Assessment', 'vulnerability_assessment'),
                ('Threat Assessment', 'threat_assessment'),
                ('Risk Analysis', 'risk_analysis')
            ]
            
            for section_title, section_key in sections:
                if section_key in results and results[section_key]:
                    story.append(PageBreak())
                    story.append(Paragraph(f"<b>{section_title}</b>", styles['Heading2']))
                    story.append(Spacer(1, 0.1*inch))
                    
                    section_data = results[section_key]
                    if isinstance(section_data, dict):
                        for key, value in section_data.items():
                            story.append(Paragraph(f"<b>Target: {key}</b>", styles['Heading3']))
                            # Handle both string and dict formats
                            if isinstance(value, dict) and 'output' in value:
                                text_content = value['output']
                            elif isinstance(value, str):
                                text_content = value
                            else:
                                text_content = str(value)
                            
                            if isinstance(text_content, str):
                                # Split long text into paragraphs
                                paragraphs = text_content.split('\n')
                                for para in paragraphs[:50]:  # Limit paragraphs
                                    if para.strip():
                                        story.append(Paragraph(para.strip(), styles['Normal']))
                            story.append(Spacer(1, 0.1*inch))
            
            doc.build(story)
            return str(filename)
        except ImportError:
            # Fallback to HTML if reportlab not available
            return self._generate_html_report(results, timestamp)
    
    def _generate_html_report(self, results, timestamp):
        """Generate HTML report"""
        filename = self.reports_dir / f"security_report_{timestamp}.html"
        
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Security Assessment Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 40px;
            background-color: #f5f5f5;
        }}
        .container {{
            background-color: white;
            padding: 40px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #0078d4;
            border-bottom: 3px solid #0078d4;
            padding-bottom: 10px;
        }}
        h2 {{
            color: #333;
            margin-top: 30px;
            border-left: 4px solid #0078d4;
            padding-left: 10px;
        }}
        h3 {{
            color: #555;
        }}
        .meta {{
            color: #666;
            font-style: italic;
            margin-bottom: 30px;
        }}
        .section {{
            margin: 20px 0;
            padding: 15px;
            background-color: #f9f9f9;
            border-radius: 5px;
        }}
        pre {{
            background-color: #1e1e1e;
            color: #d4d4d4;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 12px;
        }}
        .summary {{
            background-color: #e8f4f8;
            padding: 20px;
            border-radius: 5px;
            margin: 20px 0;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Security Assessment Report</h1>
        <div class="meta">
            Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        </div>
        
        <div class="summary">
            <h2>Executive Summary</h2>
            <p>This report contains comprehensive security assessment results including information gathering, scanning, enumeration, vulnerability assessment, threat assessment, and risk analysis.</p>
        </div>
"""
        
        sections = [
            ('Information Gathering', 'info_gathering'),
            ('Scanning', 'scanning'),
            ('Enumeration', 'enumeration'),
            ('Vulnerability Assessment', 'vulnerability_assessment'),
            ('Threat Assessment', 'threat_assessment'),
            ('Risk Analysis', 'risk_analysis')
        ]
        
        for section_title, section_key in sections:
            if section_key in results and results[section_key]:
                html_content += f"""
        <div class="section">
            <h2>{section_title}</h2>
"""
                section_data = results[section_key]
                if isinstance(section_data, dict):
                    for key, value in section_data.items():
                        html_content += f"<h3>Target: {key}</h3>\n"
                        # Handle both string and dict formats
                        if isinstance(value, dict) and 'output' in value:
                            text_content = value['output']
                        elif isinstance(value, str):
                            text_content = value
                        else:
                            text_content = str(value)
                        
                        if isinstance(text_content, str):
                            # Escape HTML and format
                            escaped_value = text_content.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                            html_content += f"<pre>{escaped_value}</pre>\n"
                elif isinstance(section_data, str):
                    escaped_value = section_data.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    html_content += f"<pre>{escaped_value}</pre>\n"
                
                html_content += "</div>\n"
        
        html_content += """
    </div>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return str(filename)
    
    def _generate_txt_report(self, results, timestamp):
        """Generate plain text report"""
        filename = self.reports_dir / f"security_report_{timestamp}.txt"
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=" * 80 + "\n")
            f.write("SECURITY ASSESSMENT REPORT\n")
            f.write("=" * 80 + "\n\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            f.write("Executive Summary\n")
            f.write("-" * 80 + "\n")
            f.write("This report contains comprehensive security assessment results including\n")
            f.write("information gathering, scanning, enumeration, vulnerability assessment,\n")
            f.write("threat assessment, and risk analysis.\n\n")
            
            sections = [
                ('Information Gathering', 'info_gathering'),
                ('Scanning', 'scanning'),
                ('Enumeration', 'enumeration'),
                ('Vulnerability Assessment', 'vulnerability_assessment'),
                ('Threat Assessment', 'threat_assessment'),
                ('Risk Analysis', 'risk_analysis')
            ]
            
            for section_title, section_key in sections:
                if section_key in results and results[section_key]:
                    f.write("\n" + "=" * 80 + "\n")
                    f.write(f"{section_title}\n")
                    f.write("=" * 80 + "\n\n")
                    
                    section_data = results[section_key]
                    if isinstance(section_data, dict):
                        for key, value in section_data.items():
                            f.write(f"Target: {key}\n")
                            f.write("-" * 80 + "\n")
                            # Handle both string and dict formats
                            if isinstance(value, dict) and 'output' in value:
                                text_content = value['output']
                            elif isinstance(value, str):
                                text_content = value
                            else:
                                text_content = str(value)
                            
                            if isinstance(text_content, str):
                                f.write(text_content)
                                f.write("\n\n")
                    elif isinstance(section_data, str):
                        f.write(section_data)
                        f.write("\n\n")
            
            f.write("\n" + "=" * 80 + "\n")
            f.write("END OF REPORT\n")
            f.write("=" * 80 + "\n")
        
        return str(filename)
    
    def _generate_json_report(self, results, timestamp):
        """Generate JSON report"""
        filename = self.reports_dir / f"security_report_{timestamp}.json"
        
        report_data = {
            'metadata': {
                'generated': datetime.now().isoformat(),
                'report_type': 'Security Assessment Report',
                'tool': 'Security Assessment Tool'
            },
            'results': results
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
        
        return str(filename)

