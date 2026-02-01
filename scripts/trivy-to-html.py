#!/usr/bin/env python3
"""
Trivy JSON to HTML Report Generator
Converts Trivy JSON scan results into a formatted HTML report
"""

import json
import sys
from datetime import datetime
from pathlib import Path


def generate_html_report(json_file, output_file, scan_target):
    """
    Generate HTML report from Trivy JSON scan results
    
    Args:
        json_file: Path to Trivy JSON output file
        output_file: Path to save HTML report
        scan_target: Name/description of what was scanned
    """
    
    # Read JSON data
    try:
        with open(json_file, 'r') as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"Error: JSON file not found: {json_file}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in {json_file}: {e}")
        sys.exit(1)
    
    # Parse results
    results = data.get('Results', [])
    
    # Count vulnerabilities by severity
    severity_counts = {
        'CRITICAL': 0,
        'HIGH': 0,
        'MEDIUM': 0,
        'LOW': 0,
        'UNKNOWN': 0
    }
    
    total_vulns = 0
    all_vulnerabilities = []
    
    for result in results:
        target = result.get('Target', 'Unknown')
        vulnerabilities = result.get('Vulnerabilities', [])
        
        if vulnerabilities:
            for vuln in vulnerabilities:
                severity = vuln.get('Severity', 'UNKNOWN')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
                total_vulns += 1
                
                all_vulnerabilities.append({
                    'target': target,
                    'vuln_id': vuln.get('VulnerabilityID', 'N/A'),
                    'pkg_name': vuln.get('PkgName', 'N/A'),
                    'installed_version': vuln.get('InstalledVersion', 'N/A'),
                    'fixed_version': vuln.get('FixedVersion', 'Not Available'),
                    'severity': severity,
                    'title': vuln.get('Title', 'No title available'),
                    'description': vuln.get('Description', 'No description available'),
                    'primary_url': vuln.get('PrimaryURL', '#')
                })
    
    # Generate HTML
    html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Trivy Security Scan Report - {scan_target}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            color: #333;
        }}
        
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            overflow: hidden;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }}
        
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        
        .header p {{
            font-size: 1.1em;
            opacity: 0.9;
        }}
        
        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            padding: 30px;
            background: #f8f9fa;
        }}
        
        .summary-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
            text-align: center;
            border-left: 4px solid #667eea;
        }}
        
        .summary-card.critical {{
            border-left-color: #dc3545;
        }}
        
        .summary-card.high {{
            border-left-color: #fd7e14;
        }}
        
        .summary-card.medium {{
            border-left-color: #ffc107;
        }}
        
        .summary-card.low {{
            border-left-color: #28a745;
        }}
        
        .summary-card h3 {{
            font-size: 0.9em;
            color: #666;
            margin-bottom: 10px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        
        .summary-card .count {{
            font-size: 2.5em;
            font-weight: bold;
            color: #333;
        }}
        
        .content {{
            padding: 30px;
        }}
        
        .vulnerability {{
            background: white;
            border: 1px solid #e0e0e0;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            transition: all 0.3s ease;
        }}
        
        .vulnerability:hover {{
            box-shadow: 0 4px 12px rgba(0,0,0,0.1);
            transform: translateY(-2px);
        }}
        
        .vuln-header {{
            display: flex;
            justify-content: space-between;
            align-items: start;
            margin-bottom: 15px;
            flex-wrap: wrap;
            gap: 10px;
        }}
        
        .vuln-id {{
            font-size: 1.2em;
            font-weight: bold;
            color: #333;
        }}
        
        .vuln-id a {{
            color: #667eea;
            text-decoration: none;
        }}
        
        .vuln-id a:hover {{
            text-decoration: underline;
        }}
        
        .severity-badge {{
            padding: 6px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        
        .severity-badge.CRITICAL {{
            background: #dc3545;
            color: white;
        }}
        
        .severity-badge.HIGH {{
            background: #fd7e14;
            color: white;
        }}
        
        .severity-badge.MEDIUM {{
            background: #ffc107;
            color: #333;
        }}
        
        .severity-badge.LOW {{
            background: #28a745;
            color: white;
        }}
        
        .severity-badge.UNKNOWN {{
            background: #6c757d;
            color: white;
        }}
        
        .vuln-details {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
            margin-bottom: 15px;
        }}
        
        .detail-item {{
            display: flex;
            flex-direction: column;
        }}
        
        .detail-label {{
            font-size: 0.85em;
            color: #666;
            margin-bottom: 5px;
            font-weight: 600;
        }}
        
        .detail-value {{
            color: #333;
            font-family: 'Courier New', monospace;
            background: #f8f9fa;
            padding: 8px;
            border-radius: 4px;
            word-break: break-all;
        }}
        
        .vuln-description {{
            margin-top: 15px;
            padding-top: 15px;
            border-top: 1px solid #e0e0e0;
        }}
        
        .vuln-description h4 {{
            font-size: 0.9em;
            color: #666;
            margin-bottom: 8px;
            text-transform: uppercase;
        }}
        
        .vuln-description p {{
            color: #555;
            line-height: 1.6;
        }}
        
        .no-vulnerabilities {{
            text-align: center;
            padding: 60px 20px;
            color: #28a745;
        }}
        
        .no-vulnerabilities h2 {{
            font-size: 2em;
            margin-bottom: 10px;
        }}
        
        .footer {{
            background: #f8f9fa;
            padding: 20px;
            text-align: center;
            color: #666;
            font-size: 0.9em;
        }}
        
        .filter-buttons {{
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }}
        
        .filter-btn {{
            padding: 8px 16px;
            border: 2px solid #667eea;
            background: white;
            color: #667eea;
            border-radius: 20px;
            cursor: pointer;
            font-weight: bold;
            transition: all 0.3s ease;
        }}
        
        .filter-btn:hover {{
            background: #667eea;
            color: white;
        }}
        
        .filter-btn.active {{
            background: #667eea;
            color: white;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Trivy Security Scan Report</h1>
            <p>{scan_target}</p>
            <p style="font-size: 0.9em; margin-top: 10px;">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <div class="summary">
            <div class="summary-card">
                <h3>Total Vulnerabilities</h3>
                <div class="count">{total_vulns}</div>
            </div>
            <div class="summary-card critical">
                <h3>Critical</h3>
                <div class="count">{severity_counts.get('CRITICAL', 0)}</div>
            </div>
            <div class="summary-card high">
                <h3>High</h3>
                <div class="count">{severity_counts.get('HIGH', 0)}</div>
            </div>
            <div class="summary-card medium">
                <h3>Medium</h3>
                <div class="count">{severity_counts.get('MEDIUM', 0)}</div>
            </div>
            <div class="summary-card low">
                <h3>Low</h3>
                <div class="count">{severity_counts.get('LOW', 0)}</div>
            </div>
        </div>
        
        <div class="content">
"""
    
    if total_vulns == 0:
        html_content += """
            <div class="no-vulnerabilities">
                <h2>✅ No Vulnerabilities Found!</h2>
                <p>Your image passed the security scan with no vulnerabilities detected.</p>
            </div>
"""
    else:
        # Add filter buttons
        html_content += """
            <div class="filter-buttons">
                <button class="filter-btn active" onclick="filterVulns('ALL')">All</button>
                <button class="filter-btn" onclick="filterVulns('CRITICAL')">Critical</button>
                <button class="filter-btn" onclick="filterVulns('HIGH')">High</button>
                <button class="filter-btn" onclick="filterVulns('MEDIUM')">Medium</button>
                <button class="filter-btn" onclick="filterVulns('LOW')">Low</button>
            </div>
            <div id="vulnerabilities-list">
"""
        
        # Sort vulnerabilities by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'UNKNOWN': 4}
        all_vulnerabilities.sort(key=lambda x: severity_order.get(x['severity'], 5))
        
        # Add each vulnerability
        for vuln in all_vulnerabilities:
            html_content += f"""
                <div class="vulnerability" data-severity="{vuln['severity']}">
                    <div class="vuln-header">
                        <div class="vuln-id">
                            <a href="{vuln['primary_url']}" target="_blank">{vuln['vuln_id']}</a>
                        </div>
                        <span class="severity-badge {vuln['severity']}">{vuln['severity']}</span>
                    </div>
                    <div class="vuln-details">
                        <div class="detail-item">
                            <span class="detail-label">Target</span>
                            <span class="detail-value">{vuln['target']}</span>
                        </div>
                        <div class="detail-item">
                            <span class="detail-label">Package</span>
                            <span class="detail-value">{vuln['pkg_name']}</span>
                        </div>
                        <div class="detail-item">
                            <span class="detail-label">Installed Version</span>
                            <span class="detail-value">{vuln['installed_version']}</span>
                        </div>
                        <div class="detail-item">
                            <span class="detail-label">Fixed Version</span>
                            <span class="detail-value">{vuln['fixed_version']}</span>
                        </div>
                    </div>
                    <div class="vuln-description">
                        <h4>Title</h4>
                        <p>{vuln['title']}</p>
                    </div>
                    <div class="vuln-description">
                        <h4>Description</h4>
                        <p>{vuln['description'][:500]}{'...' if len(vuln['description']) > 500 else ''}</p>
                    </div>
                </div>
"""
        
        html_content += """
            </div>
"""
    
    # Add JavaScript for filtering
    html_content += """
        </div>
        
        <div class="footer">
            <p>Generated by Trivy Security Scanner | Azure DevOps Pipeline</p>
        </div>
    </div>
    
    <script>
        function filterVulns(severity) {
            const vulns = document.querySelectorAll('.vulnerability');
            const buttons = document.querySelectorAll('.filter-btn');
            
            // Update active button
            buttons.forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');
            
            // Filter vulnerabilities
            vulns.forEach(vuln => {
                if (severity === 'ALL' || vuln.dataset.severity === severity) {
                    vuln.style.display = 'block';
                } else {
                    vuln.style.display = 'none';
                }
            });
        }
    </script>
</body>
</html>
"""
    
    # Write HTML file
    try:
        with open(output_file, 'w') as f:
            f.write(html_content)
        print(f"✓ HTML report generated successfully: {output_file}")
        print(f"  Total vulnerabilities: {total_vulns}")
        print(f"  CRITICAL: {severity_counts.get('CRITICAL', 0)}")
        print(f"  HIGH: {severity_counts.get('HIGH', 0)}")
        print(f"  MEDIUM: {severity_counts.get('MEDIUM', 0)}")
        print(f"  LOW: {severity_counts.get('LOW', 0)}")
    except Exception as e:
        print(f"Error writing HTML file: {e}")
        sys.exit(1)


if __name__ == '__main__':
    if len(sys.argv) != 4:
        print("Usage: python3 trivy-to-html.py <json_file> <output_html> <scan_target>")
        print("Example: python3 trivy-to-html.py scan.json report.html 'My Application'")
        sys.exit(1)
    
    json_file = sys.argv[1]
    output_file = sys.argv[2]
    scan_target = sys.argv[3]
    
    generate_html_report(json_file, output_file, scan_target)
