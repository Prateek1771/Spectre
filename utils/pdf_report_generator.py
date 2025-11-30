"""
pdf_report_generator.py - PDF Report Generator
Creates professional PDF reports for security scans using ReportLab
"""
from pathlib import Path
from datetime import datetime
from typing import Dict, Any
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.platypus import Image as RLImage
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY


class PDFReportGenerator:
    """Generates professional PDF reports for security scans."""

    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._create_custom_styles()

    def _create_custom_styles(self):
        """Create custom paragraph styles."""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#2196F3'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))

        # Heading style
        self.styles.add(ParagraphStyle(
            name='CustomHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#1976D2'),
            spaceAfter=12,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        ))

        # Subheading style
        self.styles.add(ParagraphStyle(
            name='CustomSubHeading',
            parent=self.styles['Heading3'],
            fontSize=14,
            textColor=colors.HexColor('#424242'),
            spaceAfter=10,
            spaceBefore=10,
            fontName='Helvetica-Bold'
        ))

        # Body text
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['Normal'],
            fontSize=10,
            spaceAfter=6,
            alignment=TA_JUSTIFY
        ))

    def generate_report(self, scan_result: Dict[str, Any], ai_report: str = None) -> Path:
        """
        Generate PDF report from scan results.

        Args:
            scan_result: Scan results dictionary
            ai_report: Optional AI-generated analysis

        Returns:
            Path to generated PDF file
        """
        # Create reports directory
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok=True)

        # Generate filename
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = scan_result['target'].replace('https://', '').replace('http://', '').replace('/', '_')
        filename = f"scan_{domain}_{timestamp}.pdf"
        filepath = reports_dir / filename

        # Create PDF document
        doc = SimpleDocTemplate(
            str(filepath),
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=18
        )

        # Container for PDF elements
        elements = []

        # Add title page
        elements.extend(self._create_title_page(scan_result))
        elements.append(PageBreak())

        # Add executive summary
        elements.extend(self._create_executive_summary(scan_result))
        elements.append(Spacer(1, 0.2 * inch))

        # Add AI analysis if available
        if ai_report:
            elements.extend(self._create_ai_analysis_section(ai_report))
            elements.append(PageBreak())

        # Add detailed findings
        elements.extend(self._create_findings_section(scan_result))

        # Build PDF
        doc.build(elements)

        return filepath

    def _create_title_page(self, scan_result: Dict[str, Any]) -> list:
        """Create title page elements."""
        elements = []

        # Title
        elements.append(Spacer(1, 2 * inch))
        title = Paragraph("🛡️ SECURITY SCAN REPORT", self.styles['CustomTitle'])
        elements.append(title)
        elements.append(Spacer(1, 0.3 * inch))

        # Target and date info - using Paragraphs for text wrapping
        stats = scan_result['statistics']

        # Wrap long URLs
        target_text = scan_result['target']
        if len(target_text) > 60:
            # Break long URLs
            target_text = target_text[:60] + '...'

        info_data = [
            [Paragraph('<b>Target:</b>', self.styles['CustomBody']),
             Paragraph(target_text, self.styles['CustomBody'])],
            [Paragraph('<b>Scan Date:</b>', self.styles['CustomBody']),
             Paragraph(scan_result['scan_date'], self.styles['CustomBody'])],
            [Paragraph('<b>Duration:</b>', self.styles['CustomBody']),
             Paragraph(f"{scan_result['duration']:.2f} seconds", self.styles['CustomBody'])],
            ['', ''],
            [Paragraph('<b>Security Score:</b>', self.styles['CustomBody']),
             Paragraph(f"<font size=16><b>{stats['security_score']}/100</b></font>", self.styles['CustomBody'])],
            [Paragraph('<b>Risk Level:</b>', self.styles['CustomBody']),
             Paragraph(f"<font size=16><b>{stats['risk_level']}</b></font>", self.styles['CustomBody'])],
        ]

        info_table = Table(info_data, colWidths=[2 * inch, 4 * inch])
        info_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('TEXTCOLOR', (0, 4), (0, 5), colors.HexColor('#2196F3')),
        ]))

        elements.append(info_table)
        elements.append(Spacer(1, 0.5 * inch))

        return elements

    def _create_executive_summary(self, scan_result: Dict[str, Any]) -> list:
        """Create executive summary section."""
        elements = []

        stats = scan_result['statistics']

        # Section title
        elements.append(Paragraph("EXECUTIVE SUMMARY", self.styles['CustomHeading']))
        elements.append(Spacer(1, 0.1 * inch))

        # Findings breakdown table - using Paragraphs for text wrapping
        findings_data = [
            [Paragraph('<b>Severity</b>', self.styles['CustomBody']),
             Paragraph('<b>Count</b>', self.styles['CustomBody']),
             Paragraph('<b>Description</b>', self.styles['CustomBody'])],
            [Paragraph('🔴 Critical', self.styles['CustomBody']),
             Paragraph(str(stats['critical_count']), self.styles['CustomBody']),
             Paragraph('Immediate action required', self.styles['CustomBody'])],
            [Paragraph('🟠 High', self.styles['CustomBody']),
             Paragraph(str(stats['high_count']), self.styles['CustomBody']),
             Paragraph('Should be fixed urgently', self.styles['CustomBody'])],
            [Paragraph('🟡 Medium', self.styles['CustomBody']),
             Paragraph(str(stats['medium_count']), self.styles['CustomBody']),
             Paragraph('Plan remediation soon', self.styles['CustomBody'])],
            [Paragraph('🟢 Low', self.styles['CustomBody']),
             Paragraph(str(stats['low_count']), self.styles['CustomBody']),
             Paragraph('Fix when convenient', self.styles['CustomBody'])],
            [Paragraph('🔵 Info', self.styles['CustomBody']),
             Paragraph(str(stats['info_count']), self.styles['CustomBody']),
             Paragraph('Informational only', self.styles['CustomBody'])],
            ['', '', ''],
            [Paragraph('<b>TOTAL</b>', self.styles['CustomBody']),
             Paragraph(f"<b>{str(stats['total_findings'])}</b>", self.styles['CustomBody']),
             ''],
        ]

        findings_table = Table(findings_data, colWidths=[1.5 * inch, 1 * inch, 3.5 * inch])
        findings_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2196F3')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (1, -1), 'CENTER'),
            ('ALIGN', (2, 0), (2, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('TOPPADDING', (0, 1), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 1), (-1, -1), 6),
            ('BACKGROUND', (0, 1), (-1, -2), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('BACKGROUND', (0, -1), (-1, -1), colors.HexColor('#E3F2FD')),
        ]))

        elements.append(findings_table)
        elements.append(Spacer(1, 0.3 * inch))

        # Top priority issues - with proper text wrapping
        critical_high = [f for f in scan_result['all_findings']
                        if f.severity.value in ['Critical', 'High']]

        if critical_high:
            elements.append(Paragraph("🚨 TOP PRIORITY ISSUES", self.styles['CustomSubHeading']))
            elements.append(Spacer(1, 0.1 * inch))

            for i, finding in enumerate(critical_high[:5], 1):
                severity_icon = '🔴' if finding.severity.value == 'Critical' else '🟠'
                # Truncate description if too long
                desc = finding.description
                if len(desc) > 250:
                    desc = desc[:247] + '...'

                issue_text = f"{i}. {severity_icon} <b>{finding.name}</b><br/>{desc}"
                elements.append(Paragraph(issue_text, self.styles['CustomBody']))
                elements.append(Spacer(1, 0.15 * inch))

        return elements

    def _create_ai_analysis_section(self, ai_report: str) -> list:
        """Create AI analysis section."""
        elements = []

        elements.append(Paragraph("🤖 AI-POWERED ANALYSIS & RECOMMENDATIONS", self.styles['CustomHeading']))
        elements.append(Spacer(1, 0.1 * inch))

        # Split AI report into paragraphs
        paragraphs = ai_report.split('\n\n')
        for para in paragraphs:
            if para.strip():
                # Clean up the text
                para = para.strip()

                # Handle markdown headers
                if para.startswith('##'):
                    para = para.replace('## ', '').strip()
                    # Ensure header isn't too long
                    if len(para) > 100:
                        para = para[:97] + '...'
                    elements.append(Paragraph(para, self.styles['CustomSubHeading']))
                elif para.startswith('#'):
                    para = para.replace('# ', '').strip()
                    if len(para) > 100:
                        para = para[:97] + '...'
                    elements.append(Paragraph(para, self.styles['CustomHeading']))
                else:
                    # Convert markdown bold - handle properly
                    para = para.replace('**', '<b>')
                    # Count b tags to close any unclosed ones
                    if para.count('<b>') > para.count('</b>'):
                        para += '</b>'

                    # Escape special characters that might break PDF
                    para = para.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    # But keep our formatting tags
                    para = para.replace('&lt;b&gt;', '<b>').replace('&lt;/b&gt;', '</b>')
                    para = para.replace('&lt;br/&gt;', '<br/>')

                    # Create paragraph with proper wrapping
                    try:
                        elements.append(Paragraph(para, self.styles['CustomBody']))
                    except Exception:
                        # If paragraph fails, use simplified version
                        simple_para = para.replace('<b>', '').replace('</b>', '')
                        elements.append(Paragraph(simple_para[:500], self.styles['CustomBody']))

                elements.append(Spacer(1, 0.1 * inch))

        return elements

    def _create_findings_section(self, scan_result: Dict[str, Any]) -> list:
        """Create detailed findings section."""
        elements = []

        elements.append(Paragraph("DETAILED FINDINGS", self.styles['CustomHeading']))
        elements.append(Spacer(1, 0.2 * inch))

        # Group findings by severity
        severity_order = ['Critical', 'High', 'Medium', 'Low', 'Informational']
        severity_colors = {
            'Critical': colors.HexColor('#f44336'),
            'High': colors.HexColor('#ff9800'),
            'Medium': colors.HexColor('#ffc107'),
            'Low': colors.HexColor('#4caf50'),
            'Informational': colors.HexColor('#2196F3'),
        }

        for severity in severity_order:
            findings = [f for f in scan_result['all_findings'] if f.severity.value == severity]

            if not findings:
                continue

            # Severity header
            severity_icons = {
                'Critical': '🔴',
                'High': '🟠',
                'Medium': '🟡',
                'Low': '🟢',
                'Informational': '🔵'
            }

            elements.append(Paragraph(
                f"{severity_icons.get(severity, '')} {severity.upper()} SEVERITY FINDINGS ({len(findings)})",
                self.styles['CustomSubHeading']
            ))
            elements.append(Spacer(1, 0.1 * inch))

            # Individual findings - using Paragraphs for proper text wrapping
            for i, finding in enumerate(findings, 1):
                # Truncate very long text to prevent overflow
                location = finding.location if len(finding.location) < 100 else finding.location[:97] + '...'
                evidence = finding.evidence if len(finding.evidence) < 200 else finding.evidence[:197] + '...'

                finding_data = [
                    [Paragraph('<b>Finding:</b>', self.styles['CustomBody']),
                     Paragraph(f"<b>{finding.name}</b>", self.styles['CustomBody'])],
                    [Paragraph('<b>Location:</b>', self.styles['CustomBody']),
                     Paragraph(location, self.styles['CustomBody'])],
                    [Paragraph('<b>Description:</b>', self.styles['CustomBody']),
                     Paragraph(finding.description, self.styles['CustomBody'])],
                    [Paragraph('<b>Evidence:</b>', self.styles['CustomBody']),
                     Paragraph(evidence, self.styles['CustomBody'])],
                    [Paragraph('<b>Recommendation:</b>', self.styles['CustomBody']),
                     Paragraph(finding.recommendation, self.styles['CustomBody'])],
                ]

                if finding.cvss_score:
                    finding_data.append([
                        Paragraph('<b>CVSS Score:</b>', self.styles['CustomBody']),
                        Paragraph(str(finding.cvss_score), self.styles['CustomBody'])
                    ])

                finding_table = Table(finding_data, colWidths=[1.2 * inch, 4.8 * inch])
                finding_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#F5F5F5')),
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('LEFTPADDING', (0, 0), (-1, -1), 8),
                    ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                    ('TOPPADDING', (0, 0), (-1, -1), 6),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('BOX', (0, 0), (-1, -1), 2, severity_colors.get(severity, colors.black)),
                ]))

                elements.append(finding_table)
                elements.append(Spacer(1, 0.2 * inch))

            # Page break after each severity group (except last)
            if severity != 'Informational':
                elements.append(PageBreak())

        return elements


class DOCXReportGenerator:
    """Generates professional DOCX (Word) reports for security scans."""

    def generate_report(self, scan_result: Dict[str, Any], ai_report: str = None) -> Path:
        """
        Generate DOCX report from scan results.

        Args:
            scan_result: Scan results dictionary
            ai_report: Optional AI-generated analysis

        Returns:
            Path to generated DOCX file
        """
        from docx import Document
        from docx.shared import Inches, Pt, RGBColor
        from docx.enum.text import WD_ALIGN_PARAGRAPH

        # Create reports directory
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok=True)

        # Generate filename
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = scan_result['target'].replace('https://', '').replace('http://', '').replace('/', '_')
        filename = f"scan_{domain}_{timestamp}.docx"
        filepath = reports_dir / filename

        # Create document
        doc = Document()

        # Set default font
        style = doc.styles['Normal']
        font = style.font
        font.name = 'Calibri'
        font.size = Pt(11)

        # Title
        title = doc.add_heading('🛡️ SECURITY SCAN REPORT', 0)
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER

        # Target information
        doc.add_paragraph()
        stats = scan_result['statistics']

        info_table = doc.add_table(rows=6, cols=2)
        info_table.style = 'Light Grid Accent 1'

        info_data = [
            ('Target:', scan_result['target']),
            ('Scan Date:', scan_result['scan_date']),
            ('Duration:', f"{scan_result['duration']:.2f} seconds"),
            ('Security Score:', f"{stats['security_score']}/100"),
            ('Risk Level:', stats['risk_level']),
            ('Total Findings:', str(stats['total_findings'])),
        ]

        for i, (label, value) in enumerate(info_data):
            info_table.rows[i].cells[0].text = label
            info_table.rows[i].cells[1].text = value
            # Make labels bold
            info_table.rows[i].cells[0].paragraphs[0].runs[0].bold = True

        # Executive Summary
        doc.add_page_break()
        doc.add_heading('EXECUTIVE SUMMARY', 1)

        # Findings breakdown
        findings_table = doc.add_table(rows=7, cols=3)
        findings_table.style = 'Light Grid Accent 1'

        # Header row
        hdr_cells = findings_table.rows[0].cells
        hdr_cells[0].text = 'Severity'
        hdr_cells[1].text = 'Count'
        hdr_cells[2].text = 'Description'

        # Make header bold
        for cell in hdr_cells:
            cell.paragraphs[0].runs[0].bold = True

        # Data rows
        findings_data = [
            ('🔴 Critical', stats['critical_count'], 'Immediate action required'),
            ('🟠 High', stats['high_count'], 'Should be fixed urgently'),
            ('🟡 Medium', stats['medium_count'], 'Plan remediation soon'),
            ('🟢 Low', stats['low_count'], 'Fix when convenient'),
            ('🔵 Info', stats['info_count'], 'Informational only'),
            ('TOTAL', stats['total_findings'], ''),
        ]

        for i, (severity, count, desc) in enumerate(findings_data, 1):
            row_cells = findings_table.rows[i].cells
            row_cells[0].text = severity
            row_cells[1].text = str(count)
            row_cells[2].text = desc

        # Top priority issues
        critical_high = [f for f in scan_result['all_findings']
                        if f.severity.value in ['Critical', 'High']]

        if critical_high:
            doc.add_paragraph()
            doc.add_heading('🚨 TOP PRIORITY ISSUES', 2)

            for i, finding in enumerate(critical_high[:5], 1):
                severity_icon = '🔴' if finding.severity.value == 'Critical' else '🟠'
                p = doc.add_paragraph(style='List Number')
                p.add_run(f"{severity_icon} {finding.name}\n").bold = True
                p.add_run(finding.description[:200] + "...")

        # AI Analysis
        if ai_report:
            doc.add_page_break()
            doc.add_heading('🤖 AI-POWERED ANALYSIS & RECOMMENDATIONS', 1)

            paragraphs = ai_report.split('\n\n')
            for para in paragraphs:
                if para.strip():
                    if para.startswith('##'):
                        doc.add_heading(para.replace('## ', ''), 2)
                    elif para.startswith('#'):
                        doc.add_heading(para.replace('# ', ''), 1)
                    else:
                        doc.add_paragraph(para)

        # Detailed Findings
        doc.add_page_break()
        doc.add_heading('DETAILED FINDINGS', 1)

        severity_order = ['Critical', 'High', 'Medium', 'Low', 'Informational']
        severity_icons = {
            'Critical': '🔴',
            'High': '🟠',
            'Medium': '🟡',
            'Low': '🟢',
            'Informational': '🔵'
        }

        for severity in severity_order:
            findings = [f for f in scan_result['all_findings'] if f.severity.value == severity]

            if not findings:
                continue

            doc.add_heading(
                f"{severity_icons.get(severity, '')} {severity.upper()} SEVERITY FINDINGS ({len(findings)})",
                2
            )

            for finding in findings:
                p = doc.add_paragraph()
                p.add_run(f"Finding: ").bold = True
                p.add_run(finding.name + "\n")

                p.add_run(f"Location: ").bold = True
                p.add_run(finding.location + "\n")

                p.add_run(f"Description: ").bold = True
                p.add_run(finding.description + "\n")

                p.add_run(f"Evidence: ").bold = True
                p.add_run(finding.evidence + "\n")

                p.add_run(f"Recommendation: ").bold = True
                p.add_run(finding.recommendation + "\n")

                if finding.cvss_score:
                    p.add_run(f"CVSS Score: ").bold = True
                    p.add_run(str(finding.cvss_score) + "\n")

                doc.add_paragraph()

        # Save document
        doc.save(str(filepath))

        return filepath
