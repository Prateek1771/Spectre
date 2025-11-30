"""
main.py - Enhanced Security Scanner Platform
Professional security scanning with AI-powered reporting
"""
import asyncio
import os
import sys
import json
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from tools.final_tools_and_orchestrator import SecurityScanner
from utils.report_generator import GeminiReportGenerator


class SecurityPlatformCLI:
    """Command-line interface for the security platform."""

    def __init__(self):
        load_dotenv()
        self.scanner = None
        self.report_generator = None
        self.scan_history = []

    def print_banner(self):
        """Print application banner."""
        print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║                      🛡️  SECURITY SCANNER PLATFORM                           ║
║                                                                              ║
║                  Professional Web Security Analysis Tool                    ║
║                       Powered by Google Gemini AI                           ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
        """)

    async def initialize(self):
        """Initialize the security scanner."""
        print("\n🚀 Initializing Security Scanner...\n")

        try:
            # Initialize scanner
            self.scanner = SecurityScanner()

            # Initialize AI report generator
            api_key = os.getenv("GOOGLE_API_KEY")
            if not api_key:
                print("\n⚠️  Warning: No GOOGLE_API_KEY found. AI-powered reports will be disabled.")
                print("   Get a FREE API key at: https://makersuite.google.com/\n")
                self.report_generator = None
            else:
                self.report_generator = GeminiReportGenerator(api_key)
                print("✅ AI Report Generator initialized\n")

            return True

        except Exception as e:
            print(f"\n❌ Initialization Error: {e}\n")
            return False

    def print_menu(self):
        """Print main menu."""
        print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║  MAIN MENU                                                                   ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  1. 🔍 Comprehensive Scan    - Full security scan with AI analysis          ║
║  2. 📊 View Scan History     - Review previous scan results                 ║
║  3. 📄 Generate Report       - Create detailed PDF/HTML report              ║
║  4. ❓ Help                  - Show usage guide                             ║
║  5. 🚪 Exit                  - Quit the application                         ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
        """)

    async def comprehensive_scan(self):
        """Perform comprehensive security scan with AI analysis."""
        print("\n" + "="*80)
        print("🔍 COMPREHENSIVE SECURITY SCAN")
        print("="*80)

        target = input("\nEnter target URL (e.g., https://example.com): ").strip()

        if not target:
            print("❌ URL is required!")
            return

        if not target.startswith(('http://', 'https://')):
            target = 'https://' + target

        print(f"\n⚡ Scanning {target}...")
        print("⏱️  This may take 20-45 seconds...\n")

        try:
            # Perform scan
            scan_result = await self.scanner.scan(target)

            # Save to history
            self.scan_history.append(scan_result)

            # Display summary
            self._display_scan_summary(scan_result)

            # Generate AI report if available
            if self.report_generator:
                print("\n" + "="*80)
                print("🤖 GENERATING AI-POWERED ANALYSIS & RECOMMENDATIONS")
                print("="*80)
                print("\n⏳ Analyzing findings and generating recommendations...\n")

                ai_report = await self.report_generator.generate_report(scan_result)
                print(ai_report)

                # Save report
                self._save_scan_report(scan_result, ai_report)

            # Ask if user wants to generate detailed reports
            print("\n📄 Generate detailed report?")
            print("   1. PDF Report")
            print("   2. Word (DOCX) Report")
            print("   3. Both PDF and DOCX")
            print("   4. Skip")
            choice = input("\nSelect option (1-4): ").strip()

            if choice == '1':
                await self._export_pdf_report(scan_result, ai_report)
            elif choice == '2':
                await self._export_docx_report(scan_result, ai_report)
            elif choice == '3':
                await self._export_pdf_report(scan_result, ai_report)
                await self._export_docx_report(scan_result, ai_report)

        except Exception as e:
            print(f"\n❌ Scan failed: {e}\n")
            import traceback
            traceback.print_exc()

    def _display_scan_summary(self, scan_result: dict):
        """Display scan summary."""
        stats = scan_result['statistics']

        print("\n" + "="*80)
        print("📊 SCAN RESULTS SUMMARY")
        print("="*80)
        print(f"\n🎯 Target: {scan_result['target']}")
        print(f"📅 Date: {scan_result['scan_date']}")
        print(f"⏱️  Duration: {scan_result['duration']:.2f}s")
        print(f"\n🔒 Security Score: {stats['security_score']}/100")
        print(f"⚠️  Risk Level: {stats['risk_level']}")
        print(f"\n📈 Findings Breakdown:")
        print(f"   🔴 Critical: {stats['critical_count']}")
        print(f"   🟠 High: {stats['high_count']}")
        print(f"   🟡 Medium: {stats['medium_count']}")
        print(f"   🟢 Low: {stats['low_count']}")
        print(f"   🔵 Info: {stats['info_count']}")
        print(f"\n📝 Total Findings: {stats['total_findings']}")

        # Show top critical/high findings
        critical_high = [f for f in scan_result['all_findings']
                        if f.severity.value in ['Critical', 'High']]

        if critical_high:
            print(f"\n🚨 TOP PRIORITY ISSUES:")
            for i, finding in enumerate(critical_high[:5], 1):
                severity_icon = '🔴' if finding.severity.value == 'Critical' else '🟠'
                print(f"\n   {i}. {severity_icon} {finding.name}")
                print(f"      {finding.description[:150]}...")

        print("\n" + "="*80)

    def _save_scan_report(self, scan_result: dict, ai_report: str):
        """Save scan report to file."""
        try:
            # Create reports directory
            reports_dir = Path("reports")
            reports_dir.mkdir(exist_ok=True)

            # Generate filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            domain = scan_result['target'].replace('https://', '').replace('http://', '').replace('/', '_')
            filename = f"scan_{domain}_{timestamp}.txt"

            filepath = reports_dir / filename

            # Save report
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("="*80 + "\n")
                f.write("SECURITY SCAN REPORT\n")
                f.write("="*80 + "\n\n")
                f.write(f"Target: {scan_result['target']}\n")
                f.write(f"Date: {scan_result['scan_date']}\n")
                f.write(f"Security Score: {scan_result['statistics']['security_score']}/100\n")
                f.write(f"Risk Level: {scan_result['statistics']['risk_level']}\n\n")
                f.write("="*80 + "\n")
                f.write("AI-POWERED ANALYSIS & RECOMMENDATIONS\n")
                f.write("="*80 + "\n\n")
                f.write(ai_report)
                f.write("\n\n" + "="*80 + "\n")
                f.write("DETAILED FINDINGS\n")
                f.write("="*80 + "\n\n")

                for i, finding in enumerate(scan_result['all_findings'], 1):
                    f.write(f"\n{i}. [{finding.severity.value.upper()}] {finding.name}\n")
                    f.write(f"   Description: {finding.description}\n")
                    f.write(f"   Location: {finding.location}\n")
                    f.write(f"   Evidence: {finding.evidence}\n")
                    f.write(f"   Recommendation: {finding.recommendation}\n")
                    if finding.cvss_score:
                        f.write(f"   CVSS Score: {finding.cvss_score}\n")

            print(f"\n💾 Report saved to: {filepath}")

        except Exception as e:
            print(f"\n⚠️  Could not save report: {e}")

    async def _export_pdf_report(self, scan_result: dict, ai_report: str = None):
        """Export PDF report."""
        try:
            from utils.pdf_report_generator import PDFReportGenerator

            print("\n⏳ Generating PDF report...")
            pdf_gen = PDFReportGenerator()
            filepath = pdf_gen.generate_report(scan_result, ai_report)

            print(f"\n✅ PDF report generated: {filepath}")
            print(f"📂 Open {filepath} with any PDF reader to view the report")

        except Exception as e:
            print(f"\n❌ Could not generate PDF report: {e}")
            import traceback
            traceback.print_exc()

    async def _export_docx_report(self, scan_result: dict, ai_report: str = None):
        """Export DOCX (Word) report."""
        try:
            from utils.pdf_report_generator import DOCXReportGenerator

            print("\n⏳ Generating Word document...")
            docx_gen = DOCXReportGenerator()
            filepath = docx_gen.generate_report(scan_result, ai_report)

            print(f"\n✅ Word report generated: {filepath}")
            print(f"📂 Open {filepath} with Microsoft Word or any DOCX-compatible application")

        except Exception as e:
            print(f"\n❌ Could not generate Word report: {e}")
            import traceback
            traceback.print_exc()

    def view_scan_history(self):
        """View previous scan results."""
        print("\n" + "="*80)
        print("📊 SCAN HISTORY")
        print("="*80)

        if not self.scan_history:
            print("\nNo scans performed yet.")
            input("\nPress Enter to continue...")
            return

        for i, scan in enumerate(self.scan_history, 1):
            print(f"\n{i}. {scan['target']}")
            print(f"   Date: {scan['scan_date']}")
            print(f"   Score: {scan['statistics']['security_score']}/100")
            print(f"   Risk: {scan['statistics']['risk_level']}")
            print(f"   Findings: {scan['statistics']['total_findings']}")

        input("\nPress Enter to continue...")

    def show_help(self):
        """Show help information."""
        print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║  HELP & USAGE GUIDE                                                          ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  🔍 COMPREHENSIVE SCAN                                                       ║
║  Performs a complete security assessment using 14+ professional tools:       ║
║    • SSL/TLS Analysis          • Security Headers                           ║
║    • Port Scanning             • DNS Security                               ║
║    • Cookie Analysis           • Form Security (CSRF)                        ║
║    • XSS Detection             • SQL Injection Testing                       ║
║    • External Resources        • Content Security Policy                     ║
║    • Technology Detection      • Robots.txt Analysis                         ║
║    • Subdomain Discovery       • WHOIS Information                           ║
║                                                                              ║
║  🤖 AI-POWERED ANALYSIS                                                      ║
║  Powered by Google Gemini AI to provide:                                     ║
║    • Executive summary of security posture                                   ║
║    • Prioritized list of vulnerabilities                                     ║
║    • Step-by-step remediation guide                                          ║
║    • Code examples and best practices                                        ║
║    • Estimated fix time and difficulty                                       ║
║                                                                              ║
║  📄 REPORT GENERATION                                                        ║
║    • Text reports saved automatically                                        ║
║    • Professional PDF reports                                                ║
║    • Word (DOCX) documents                                                   ║
║                                                                              ║
║  🆓 FREE TIER                                                                ║
║    • Google Gemini Flash: 60 requests/minute                                ║
║    • No credit card required                                                 ║
║    • Get API key: https://makersuite.google.com/                            ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
        """)
        input("\nPress Enter to continue...")

    async def run(self):
        """Main application loop."""
        self.print_banner()

        # Initialize
        if not await self.initialize():
            return

        # Main loop
        while True:
            try:
                self.print_menu()
                choice = input("Select option (1-5): ").strip()

                if choice == '1':
                    await self.comprehensive_scan()
                elif choice == '2':
                    self.view_scan_history()
                elif choice == '3':
                    if self.scan_history:
                        print("\n📄 Generate report for last scan:")
                        print("   1. PDF Report")
                        print("   2. Word (DOCX) Report")
                        print("   3. Both")
                        report_choice = input("\nSelect option (1-3): ").strip()

                        ai_report = None  # Could store this from scan if needed

                        if report_choice == '1':
                            await self._export_pdf_report(self.scan_history[-1], ai_report)
                        elif report_choice == '2':
                            await self._export_docx_report(self.scan_history[-1], ai_report)
                        elif report_choice == '3':
                            await self._export_pdf_report(self.scan_history[-1], ai_report)
                            await self._export_docx_report(self.scan_history[-1], ai_report)
                    else:
                        print("\n❌ No scans available. Please run a scan first.")
                    input("\nPress Enter to continue...")
                elif choice == '4':
                    self.show_help()
                elif choice == '5':
                    print("\n👋 Thanks for using Security Scanner Platform!")
                    print("Stay secure! 🛡️\n")
                    break
                else:
                    print("\n❌ Invalid choice. Please select 1-5.\n")
                    input("\nPress Enter to continue...")

            except KeyboardInterrupt:
                print("\n\n👋 Goodbye!\n")
                break
            except Exception as e:
                print(f"\n❌ Error: {e}\n")
                import traceback
                traceback.print_exc()
                input("\nPress Enter to continue...")


async def main():
    """Application entry point."""
    cli = SecurityPlatformCLI()
    await cli.run()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\n👋 Goodbye!\n")
    except Exception as e:
        print(f"\n❌ Fatal error: {e}\n")
        import traceback
        traceback.print_exc()
