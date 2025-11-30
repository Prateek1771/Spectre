"""
report_generator.py - AI-Powered Report Generation using Google Gemini
Generates comprehensive security reports with remediation recommendations
"""
import google.generativeai as genai
from typing import Dict, Any, List


class GeminiReportGenerator:
    """
    Generates AI-powered security reports using Google Gemini.
    Provides executive summaries, prioritized remediation steps, and code examples.
    """

    def __init__(self, api_key: str):
        """Initialize Gemini report generator."""
        genai.configure(api_key=api_key)
        self.model = genai.GenerativeModel(
            'gemini-1.5-flash',
            generation_config={
                'temperature': 0.7,
                'top_p': 0.9,
                'max_output_tokens': 2048,
            }
        )

    async def generate_report(self, scan_result: Dict[str, Any]) -> str:
        """
        Generate comprehensive AI-powered security report.

        Args:
            scan_result: Scan results dictionary from SecurityScanner

        Returns:
            Formatted report string with analysis and recommendations
        """
        # Extract key information
        target = scan_result['target']
        stats = scan_result['statistics']
        findings = scan_result['all_findings']

        # Group findings by severity
        critical_findings = [f for f in findings if f.severity.value == 'Critical']
        high_findings = [f for f in findings if f.severity.value == 'High']
        medium_findings = [f for f in findings if f.severity.value == 'Medium']

        # Build prompt for Gemini
        prompt = self._build_analysis_prompt(
            target, stats, critical_findings, high_findings, medium_findings
        )

        try:
            # Generate report using Gemini
            response = self.model.generate_content(prompt)
            return response.text

        except Exception as e:
            return f"Error generating AI report: {str(e)}\n\nPlease review the detailed findings below."

    def _build_analysis_prompt(
        self,
        target: str,
        stats: Dict,
        critical: List,
        high: List,
        medium: List
    ) -> str:
        """Build prompt for Gemini analysis."""

        prompt = f"""You are an expert cybersecurity analyst. Analyze the following security scan results and provide a comprehensive report.

TARGET: {target}
SECURITY SCORE: {stats['security_score']}/100
RISK LEVEL: {stats['risk_level']}

FINDINGS SUMMARY:
- Critical: {stats['critical_count']}
- High: {stats['high_count']}
- Medium: {stats['medium_count']}
- Low: {stats['low_count']}
- Info: {stats['info_count']}

CRITICAL VULNERABILITIES:
{self._format_findings_for_prompt(critical) if critical else 'None'}

HIGH SEVERITY VULNERABILITIES:
{self._format_findings_for_prompt(high) if high else 'None'}

MEDIUM SEVERITY VULNERABILITIES:
{self._format_findings_for_prompt(medium[:5]) if medium else 'None'}

Please provide:

1. EXECUTIVE SUMMARY (3-4 sentences)
   - Overall security posture
   - Main concerns
   - Business impact

2. CRITICAL ISSUES & IMMEDIATE ACTIONS (if any)
   - List each critical vulnerability
   - Why it's dangerous
   - Exact steps to fix it
   - Code examples where applicable

3. HIGH PRIORITY RECOMMENDATIONS
   - Top 5 most important fixes
   - Estimated time for each
   - Technical difficulty level (Easy/Medium/Hard)
   - Step-by-step remediation

4. SECURITY BEST PRACTICES
   - 3-5 general recommendations
   - Based on detected technologies and issues

5. COMPLIANCE CONSIDERATIONS
   - OWASP Top 10 relevance
   - Industry standards (PCI-DSS, GDPR if relevant)

Format your response in a clear, professional manner suitable for both technical and non-technical stakeholders.
Use markdown formatting for better readability."""

        return prompt

    def _format_findings_for_prompt(self, findings: List) -> str:
        """Format findings list for inclusion in prompt."""
        if not findings:
            return "None"

        formatted = []
        for i, finding in enumerate(findings[:10], 1):  # Limit to 10 for token efficiency
            formatted.append(f"""
{i}. {finding.name} [{finding.severity.value}]
   Description: {finding.description}
   Location: {finding.location}
   Recommendation: {finding.recommendation}
   CVSS Score: {finding.cvss_score if finding.cvss_score else 'N/A'}
""")

        return "\n".join(formatted)


class ReportFormatter:
    """Helper class for formatting scan results."""

    @staticmethod
    def format_text_report(scan_result: Dict[str, Any]) -> str:
        """Format scan result as plain text report."""
        lines = []
        lines.append("="*80)
        lines.append("SECURITY SCAN REPORT")
        lines.append("="*80)
        lines.append(f"\nTarget: {scan_result['target']}")
        lines.append(f"Date: {scan_result['scan_date']}")
        lines.append(f"Duration: {scan_result['duration']:.2f}s")

        stats = scan_result['statistics']
        lines.append(f"\nSecurity Score: {stats['security_score']}/100")
        lines.append(f"Risk Level: {stats['risk_level']}")

        lines.append(f"\nFindings Breakdown:")
        lines.append(f"  Critical: {stats['critical_count']}")
        lines.append(f"  High: {stats['high_count']}")
        lines.append(f"  Medium: {stats['medium_count']}")
        lines.append(f"  Low: {stats['low_count']}")
        lines.append(f"  Info: {stats['info_count']}")

        lines.append("\n" + "="*80)
        lines.append("DETAILED FINDINGS")
        lines.append("="*80)

        for i, finding in enumerate(scan_result['all_findings'], 1):
            lines.append(f"\n{i}. [{finding.severity.value.upper()}] {finding.name}")
            lines.append(f"   Location: {finding.location}")
            lines.append(f"   Description: {finding.description}")
            lines.append(f"   Evidence: {finding.evidence}")
            lines.append(f"   Recommendation: {finding.recommendation}")
            if finding.cvss_score:
                lines.append(f"   CVSS Score: {finding.cvss_score}")

        return "\n".join(lines)

    @staticmethod
    def format_json_report(scan_result: Dict[str, Any]) -> str:
        """Format scan result as JSON."""
        import json
        # Convert findings to dictionaries
        result_copy = scan_result.copy()
        result_copy['all_findings'] = [
            {
                'name': f.name,
                'severity': f.severity.value,
                'description': f.description,
                'location': f.location,
                'evidence': f.evidence,
                'recommendation': f.recommendation,
                'cvss_score': f.cvss_score
            }
            for f in scan_result['all_findings']
        ]

        # Remove tool_results as they contain complex objects
        if 'tool_results' in result_copy:
            del result_copy['tool_results']

        return json.dumps(result_copy, indent=2)
