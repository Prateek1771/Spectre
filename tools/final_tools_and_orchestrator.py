"""
final_tools_and_orchestrator.py - Last 3 Tools + Scanner Orchestrator
"""
import asyncio
import aiohttp
import time
from typing import List, Dict, Any
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin

from tools.base_tool import SecurityTool, Finding, Severity, ToolResult


# ================================================================================
# Tool #8: Form Security Analyzer
# ================================================================================

class FormAnalyzer(SecurityTool):
    """Analyzes HTML forms for security issues."""
    
    def __init__(self):
        super().__init__(
            name="Form Security Analyzer",
            category="Web Security",
            description="Checks forms for CSRF protection and autocomplete issues"
        )
        self.timeout = 20
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')
                    
                    # Find all forms
                    forms = soup.find_all('form')
                    
                    if not forms:
                        return findings
                    
                    for idx, form in enumerate(forms, 1):
                        # Check for CSRF token
                        has_csrf = self._check_csrf_token(form)
                        if not has_csrf and form.get('method', '').lower() == 'post':
                            findings.append(Finding(
                                name=f"Missing CSRF Protection (Form #{idx})",
                                severity=Severity.HIGH,
                                description=f"Form #{idx} on the page lacks CSRF (Cross-Site Request Forgery) protection. Attackers can create malicious websites that submit this form on behalf of authenticated users, performing unwanted actions like changing passwords or making purchases.",
                                location=url,
                                evidence=f"POST form without CSRF token. Form action: {form.get('action', 'same page')}",
                                recommendation="Add CSRF tokens to all forms. Use framework-provided CSRF protection (Django: {% csrf_token %}, Express: csurf middleware)",
                                cvss_score=8.1
                            ))
                        
                        # Check autocomplete on sensitive fields
                        sensitive_fields = form.find_all('input', {'type': ['password', 'email']})
                        for field in sensitive_fields:
                            if field.get('autocomplete') != 'off':
                                field_type = field.get('type', 'text')
                                field_name = field.get('name', 'unnamed')
                                
                                findings.append(Finding(
                                    name=f"Autocomplete Enabled on Sensitive Field",
                                    severity=Severity.LOW,
                                    description=f"Autocomplete is enabled on {field_type} field '{field_name}'. Browsers will store and auto-fill this data, which can be accessed by other users on shared computers or extracted by malware.",
                                    location=url,
                                    evidence=f"Field '{field_name}' ({field_type}) allows autocomplete",
                                    recommendation=f"Add autocomplete='off' or autocomplete='new-password' to sensitive input fields",
                                    cvss_score=3.5
                                ))
        
        except Exception as e:
            pass
        
        return findings
    
    def _check_csrf_token(self, form) -> bool:
        """Check if form has CSRF protection."""
        # Look for hidden input with common CSRF token names
        csrf_names = ['csrf', 'csrf_token', '_token', 'authenticity_token', '__RequestVerificationToken']
        hidden_inputs = form.find_all('input', {'type': 'hidden'})
        
        for inp in hidden_inputs:
            name = inp.get('name', '').lower()
            if any(csrf_name in name for csrf_name in csrf_names):
                return True
        
        return False


# ================================================================================
# Tool #9: External Resource Analyzer
# ================================================================================

class ExternalResourceAnalyzer(SecurityTool):
    """Analyzes external resources and dependencies."""
    
    def __init__(self):
        super().__init__(
            name="External Resource Analyzer",
            category="Web Security",
            description="Checks for insecure external resources and CDN usage"
        )
        self.timeout = 20
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)
        domain = self._extract_domain(url)
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')
                    
                    # Check external scripts
                    scripts = soup.find_all('script', src=True)
                    external_scripts = [s for s in scripts if not self._is_same_domain(s['src'], domain)]
                    
                    for script in external_scripts:
                        src = script['src']
                        
                        # Check for HTTP (insecure) external resources
                        if src.startswith('http://'):
                            findings.append(Finding(
                                name="Insecure External Script",
                                severity=Severity.HIGH,
                                description=f"Page loads JavaScript from insecure HTTP URL: {src}. Scripts loaded over HTTP can be intercepted and modified by attackers (MITM attack), allowing code injection into your site. This completely compromises page security.",
                                location=url,
                                evidence=f"<script src='{src}'>",
                                recommendation=f"Change to HTTPS: {src.replace('http://', 'https://')}",
                                cvss_score=7.5
                            ))
                        
                        # Check for missing SRI
                        if not script.get('integrity'):
                            findings.append(Finding(
                                name="External Script Without SRI",
                                severity=Severity.MEDIUM,
                                description=f"External script from {src} lacks Subresource Integrity (SRI). If the CDN is compromised or DNS hijacked, malicious code could be injected. SRI ensures the file hasn't been tampered with.",
                                location=url,
                                evidence=f"<script> tag missing 'integrity' attribute",
                                recommendation="Add SRI hash: <script src='...' integrity='sha384-...' crossorigin='anonymous'>",
                                cvss_score=5.9
                            ))
                    
                    # Check external stylesheets
                    styles = soup.find_all('link', rel='stylesheet', href=True)
                    for style in styles:
                        href = style['href']
                        if href.startswith('http://') and not self._is_same_domain(href, domain):
                            findings.append(Finding(
                                name="Insecure External Stylesheet",
                                severity=Severity.MEDIUM,
                                description=f"Page loads CSS over insecure HTTP: {href}. While less dangerous than scripts, attackers can still inject malicious CSS to steal data or deface the site.",
                                location=url,
                                evidence=f"<link href='{href}'>",
                                recommendation="Use HTTPS for all external resources",
                                cvss_score=5.0
                            ))
        
        except Exception as e:
            pass
        
        return findings
    
    def _is_same_domain(self, resource_url: str, page_domain: str) -> bool:
        """Check if resource is from same domain."""
        if resource_url.startswith('//'):
            resource_url = 'https:' + resource_url
        elif resource_url.startswith('/'):
            return True
        
        try:
            resource_domain = urlparse(resource_url).netloc
            return resource_domain == page_domain or not resource_domain
        except:
            return True


# ================================================================================
# Tool #10: Content Security Policy Analyzer
# ================================================================================

class CSPAnalyzer(SecurityTool):
    """Analyzes Content Security Policy configuration."""
    
    def __init__(self):
        super().__init__(
            name="CSP Analyzer",
            category="Web Security",
            description="Analyzes Content Security Policy headers"
        )
        self.timeout = 15
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    headers = {k.lower(): v for k, v in response.headers.items()}
                    
                    csp = headers.get('content-security-policy', '')
                    
                    if not csp:
                        findings.append(Finding(
                            name="Missing Content Security Policy",
                            severity=Severity.HIGH,
                            description="No Content-Security-Policy header found. CSP is a critical defense against XSS attacks by controlling which resources can load. Without CSP, any injected script will execute freely in the user's browser.",
                            location=url,
                            evidence="CSP header not present in HTTP response",
                            recommendation="Add CSP header: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'",
                            cvss_score=6.5
                        ))
                    else:
                        # Analyze CSP configuration
                        findings.extend(self._analyze_csp(csp, url))
        
        except Exception as e:
            pass
        
        return findings
    
    def _analyze_csp(self, csp: str, url: str) -> List[Finding]:
        """Analyze CSP directives."""
        findings = []
        csp_lower = csp.lower()
        
        # Check for unsafe-inline
        if "'unsafe-inline'" in csp_lower:
            findings.append(Finding(
                name="CSP Allows unsafe-inline",
                severity=Severity.MEDIUM,
                description="CSP policy allows 'unsafe-inline' which permits inline scripts and styles. This significantly weakens XSS protection as attackers can inject inline <script> tags. CSP's main benefit is nullified.",
                location=url,
                evidence="'unsafe-inline' found in CSP directive",
                recommendation="Remove 'unsafe-inline'. Use nonces or hashes: script-src 'self' 'nonce-random123'",
                cvss_score=5.5
            ))
        
        # Check for unsafe-eval
        if "'unsafe-eval'" in csp_lower:
            findings.append(Finding(
                name="CSP Allows unsafe-eval",
                severity=Severity.MEDIUM,
                description="CSP policy allows 'unsafe-eval' which permits eval() and Function() constructors. These functions execute strings as code, making XSS exploitation easier.",
                location=url,
                evidence="'unsafe-eval' found in CSP directive",
                recommendation="Remove 'unsafe-eval'. Refactor code to avoid eval() and Function()",
                cvss_score=5.0
            ))
        
        # Check for wildcard
        if "*" in csp_lower or "http:" in csp_lower or "https:" in csp_lower:
            if "default-src *" in csp_lower or "script-src *" in csp_lower:
                findings.append(Finding(
                    name="Overly Permissive CSP",
                    severity=Severity.MEDIUM,
                    description="CSP uses wildcard (*) or allows all HTTP/HTTPS sources. This defeats CSP's purpose by allowing resources from any domain. Attackers can load malicious scripts from domains they control.",
                    location=url,
                    evidence="Wildcard or broad source allowance in CSP",
                    recommendation="Restrict to specific trusted domains: script-src 'self' cdn.example.com",
                    cvss_score=5.5
                ))
        
        return findings


# ================================================================================
# SCANNER ORCHESTRATOR - Runs All 10 Tools in Parallel
# ================================================================================

class SecurityScanner:
    """Orchestrates parallel execution of all security tools."""
    
    def __init__(self):
        # Import all tools
        from tools.ssl_analyzer import SSLAnalyzer
        from tools.security_headers import SecurityHeadersAnalyzer
        from tools.additional_tools import (
            PortScanner, DNSAnalyzer,
            TechnologyDetector, RobotsTxtAnalyzer
        )
        from tools.advanced_tools import (
            SubdomainEnumerator, WHOISAnalyzer
        )
        from tools.improved_scanners import (
            ImprovedCookieAnalyzer,
            ImprovedFormAnalyzer,
            ImprovedXSSScanner,
            ImprovedSQLInjectionScanner
        )

        # Initialize all 14 tools (using improved versions for better accuracy)
        self.tools = [
            # Core security tools (1-10)
            SSLAnalyzer(),
            SecurityHeadersAnalyzer(),
            PortScanner(),
            DNSAnalyzer(),
            ImprovedCookieAnalyzer(),       # Using improved version
            ImprovedFormAnalyzer(),         # Using improved version
            ExternalResourceAnalyzer(),
            CSPAnalyzer(),
            TechnologyDetector(),
            RobotsTxtAnalyzer(),
            # Advanced security tools (11-14) - Using improved versions
            ImprovedXSSScanner(),           # Using improved version
            ImprovedSQLInjectionScanner(),  # Using improved version
            SubdomainEnumerator(),
            WHOISAnalyzer(),
        ]

        print(f"\n✅ Initialized {len(self.tools)} security tools (with enhanced detection)")
    
    async def scan(self, target: str) -> Dict[str, Any]:
        """Run all tools in parallel and aggregate results."""
        print(f"\n🔍 Starting comprehensive scan of {target}")
        print(f"⚡ Running {len(self.tools)} tools in parallel...\n")
        
        start_time = time.time()
        
        # Run all tools in parallel
        tasks = [tool.scan(target) for tool in self.tools]
        results: List[ToolResult] = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions
        valid_results = [r for r in results if isinstance(r, ToolResult)]
        
        # Print progress
        for result in valid_results:
            status_icon = "✅" if result.status == "success" else "❌"
            finding_count = len(result.findings)
            print(f"{status_icon} {result.tool_name}: {finding_count} findings ({result.duration:.2f}s)")
        
        duration = time.time() - start_time
        
        # Aggregate all findings
        all_findings = []
        for result in valid_results:
            all_findings.extend(result.findings)
        
        # Calculate statistics
        stats = self._calculate_statistics(all_findings, valid_results, duration)
        
        print(f"\n⏱️  Total scan time: {duration:.2f} seconds")
        print(f"📊 Total findings: {stats['total_findings']}")
        print(f"   🔴 Critical: {stats['critical_count']}")
        print(f"   🟠 High: {stats['high_count']}")
        print(f"   🟡 Medium: {stats['medium_count']}")
        print(f"   🟢 Low: {stats['low_count']}")
        print(f"   🔵 Info: {stats['info_count']}")
        
        return {
            'target': target,
            'scan_date': time.strftime('%Y-%m-%d %H:%M:%S'),
            'duration': duration,
            'tool_results': valid_results,
            'all_findings': all_findings,
            'statistics': stats
        }
    
    def _calculate_statistics(self, findings: List[Finding], results: List[ToolResult], duration: float) -> Dict:
        """Calculate scan statistics."""
        severity_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }
        
        for finding in findings:
            if finding.severity == Severity.CRITICAL:
                severity_counts['critical'] += 1
            elif finding.severity == Severity.HIGH:
                severity_counts['high'] += 1
            elif finding.severity == Severity.MEDIUM:
                severity_counts['medium'] += 1
            elif finding.severity == Severity.LOW:
                severity_counts['low'] += 1
            else:
                severity_counts['info'] += 1
        
        # Calculate security score (0-100)
        score = 100
        score -= severity_counts['critical'] * 25
        score -= severity_counts['high'] * 15
        score -= severity_counts['medium'] * 8
        score -= severity_counts['low'] * 3
        score = max(0, score)
        
        # Determine risk level
        if score >= 90:
            risk_level = "LOW RISK"
        elif score >= 70:
            risk_level = "MODERATE RISK"
        elif score >= 50:
            risk_level = "HIGH RISK"
        else:
            risk_level = "CRITICAL RISK"
        
        return {
            'total_findings': len(findings),
            'critical_count': severity_counts['critical'],
            'high_count': severity_counts['high'],
            'medium_count': severity_counts['medium'],
            'low_count': severity_counts['low'],
            'info_count': severity_counts['info'],
            'security_score': round(score, 1),
            'risk_level': risk_level,
            'tools_run': len(results),
            'scan_duration': round(duration, 2)
        }


# Simple CLI for testing
if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python final_tools_and_orchestrator.py <target_url>")
        print("Example: python final_tools_and_orchestrator.py https://example.com")
        sys.exit(1)
    
    target = sys.argv[1]
    
    scanner = SecurityScanner()
    result = asyncio.run(scanner.scan(target))
    
    print("\n" + "="*80)
    print("SCAN COMPLETE!")
    print("="*80)
