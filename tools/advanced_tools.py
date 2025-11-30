"""
advanced_tools.py - Advanced Security Testing Tools
XSS Detection, SQL Injection Testing, Subdomain Enumeration, WHOIS Lookup
"""
import asyncio
import aiohttp
import socket
import re
import urllib.parse
from typing import List, Dict, Any
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup

from tools.base_tool import SecurityTool, Finding, Severity, ToolResult


# ================================================================================
# Tool #11: XSS Vulnerability Scanner
# ================================================================================

class XSSScanner(SecurityTool):
    """Detects potential Cross-Site Scripting (XSS) vulnerabilities."""

    def __init__(self):
        super().__init__(
            name="XSS Vulnerability Scanner",
            category="Web Application Security",
            description="Detects potential XSS vulnerabilities in forms and URL parameters"
        )
        self.timeout = 30
        self.xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "javascript:alert('XSS')",
            "<svg/onload=alert('XSS')>",
        ]

    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)

        try:
            async with aiohttp.ClientSession() as session:
                # Get the page
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')

                    # Check for reflected XSS in URL parameters
                    findings.extend(await self._check_url_reflection(url, html, session))

                    # Check forms for XSS
                    forms = soup.find_all('form')
                    for form in forms[:3]:  # Limit to first 3 forms
                        findings.extend(await self._check_form_xss(url, form, session))

                    # Check for DOM-based XSS indicators
                    findings.extend(self._check_dom_xss_indicators(html, url))

        except Exception as e:
            pass

        return findings

    async def _check_url_reflection(self, url: str, html: str, session) -> List[Finding]:
        """Check if URL parameters are reflected in response."""
        findings = []

        if '?' not in url:
            return findings

        try:
            # Test with a unique marker
            test_marker = "xss_test_12345"
            test_url = f"{url}&test={test_marker}"

            async with session.get(test_url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                response_text = await response.text()

                if test_marker in response_text:
                    # Check if it's in a dangerous context
                    if f"<" in response_text or "javascript:" in response_text.lower():
                        findings.append(Finding(
                            name="Potential Reflected XSS Vulnerability",
                            severity=Severity.HIGH,
                            description=f"URL parameters are reflected in the page response without proper encoding. This could allow attackers to inject malicious JavaScript that executes in victims' browsers, stealing credentials, session tokens, or performing actions on their behalf.",
                            location=url,
                            evidence=f"Parameter value '{test_marker}' was reflected in response",
                            recommendation="Implement proper output encoding/escaping for all user input. Use context-aware encoding (HTML entity encoding, JavaScript encoding, URL encoding). Consider implementing Content Security Policy (CSP).",
                            cvss_score=7.5
                        ))

        except Exception:
            pass

        return findings

    async def _check_form_xss(self, url: str, form, session) -> List[Finding]:
        """Check form inputs for XSS vulnerabilities."""
        findings = []

        try:
            # Get form action and method
            action = form.get('action', '')
            method = form.get('method', 'get').lower()
            form_url = urljoin(url, action) if action else url

            # Get all input fields
            inputs = form.find_all(['input', 'textarea'])

            if not inputs:
                return findings

            # Build test data
            test_data = {}
            for inp in inputs:
                name = inp.get('name')
                if name:
                    test_data[name] = "<test>"

            # Test the form
            if method == 'post':
                async with session.post(form_url, data=test_data, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    response_text = await response.text()
            else:
                async with session.get(form_url, params=test_data, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    response_text = await response.text()

            # Check if input is reflected without encoding
            if "<test>" in response_text:
                findings.append(Finding(
                    name="Form Input Reflected Without Encoding",
                    severity=Severity.HIGH,
                    description=f"Form inputs are reflected in the response without proper HTML encoding. This creates an XSS vulnerability where attackers can inject malicious scripts through form fields. The scripts execute in other users' browsers, potentially stealing sensitive data or performing unauthorized actions.",
                    location=form_url,
                    evidence=f"Form input '<test>' reflected unencoded in response",
                    recommendation="Encode all user input before displaying it: Use HTML entity encoding for HTML context, JavaScript encoding for JS context. Implement strict Content Security Policy. Validate input on server-side.",
                    cvss_score=7.3
                ))

        except Exception:
            pass

        return findings

    def _check_dom_xss_indicators(self, html: str, url: str) -> List[Finding]:
        """Check for DOM-based XSS indicators."""
        findings = []

        # Dangerous JavaScript patterns
        dangerous_patterns = [
            r'document\.write\s*\(',
            r'innerHTML\s*=',
            r'eval\s*\(',
            r'location\.hash',
            r'location\.search',
        ]

        for pattern in dangerous_patterns:
            if re.search(pattern, html, re.IGNORECASE):
                findings.append(Finding(
                    name="Potential DOM-based XSS Indicator",
                    severity=Severity.MEDIUM,
                    description=f"Page contains JavaScript code that uses potentially dangerous functions ({pattern}). If user-controlled data flows into these functions without sanitization, it could lead to DOM-based XSS where malicious scripts execute entirely in the browser.",
                    location=url,
                    evidence=f"Dangerous JavaScript pattern detected: {pattern}",
                    recommendation="Avoid dangerous JavaScript functions (eval, document.write, innerHTML with user data). Use safe alternatives (textContent, createElement). Implement input validation and sanitization. Use DOMPurify library for sanitizing HTML.",
                    cvss_score=5.5
                ))
                break  # Report once

        return findings


# ================================================================================
# Tool #12: SQL Injection Scanner
# ================================================================================

class SQLInjectionScanner(SecurityTool):
    """Detects potential SQL Injection vulnerabilities."""

    def __init__(self):
        super().__init__(
            name="SQL Injection Scanner",
            category="Web Application Security",
            description="Tests for SQL injection vulnerabilities in URL parameters and forms"
        )
        self.timeout = 30

    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)

        try:
            async with aiohttp.ClientSession() as session:
                # Test URL parameters
                if '?' in url:
                    findings.extend(await self._test_url_sqli(url, session))

                # Get page and test forms
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')

                    forms = soup.find_all('form')
                    for form in forms[:2]:  # Limit to first 2 forms
                        findings.extend(await self._test_form_sqli(url, form, session))

        except Exception as e:
            pass

        return findings

    async def _test_url_sqli(self, url: str, session) -> List[Finding]:
        """Test URL parameters for SQL injection."""
        findings = []

        sql_payloads = [
            "'",
            "' OR '1'='1",
            "1' AND '1'='1",
            "'; DROP TABLE users--",
        ]

        error_indicators = [
            "sql syntax",
            "mysql_fetch",
            "syntax error",
            "odbc_",
            "postgresql",
            "sqlite",
            "unclosed quotation",
            "quoted string not properly terminated",
        ]

        try:
            # Get baseline response
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                baseline_text = await response.text()
                baseline_length = len(baseline_text)

            # Test with SQL payloads
            for payload in sql_payloads[:2]:  # Test first 2 payloads
                test_url = url + urllib.parse.quote(payload)

                try:
                    async with session.get(test_url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                        response_text = await response.text()

                        # Check for SQL error messages
                        for indicator in error_indicators:
                            if indicator.lower() in response_text.lower():
                                findings.append(Finding(
                                    name="SQL Injection Vulnerability Detected",
                                    severity=Severity.CRITICAL,
                                    description=f"SQL error message detected in response when testing with SQL injection payload. This indicates the application is vulnerable to SQL injection, allowing attackers to manipulate database queries. Attackers can steal all database data, modify/delete records, bypass authentication, and potentially execute system commands.",
                                    location=url,
                                    evidence=f"SQL error indicator found: '{indicator}' when testing payload: {payload}",
                                    recommendation="IMMEDIATE ACTION REQUIRED: 1) Use parameterized queries (prepared statements) for all database operations. 2) Use ORM frameworks that handle SQL safely. 3) Never concatenate user input into SQL queries. 4) Implement input validation and sanitization. 5) Apply principle of least privilege to database accounts.",
                                    cvss_score=9.8
                                ))
                                return findings  # Return immediately on detection

                        # Check for significant response differences (might indicate blind SQL injection)
                        if abs(len(response_text) - baseline_length) > 500:
                            findings.append(Finding(
                                name="Potential Blind SQL Injection",
                                severity=Severity.HIGH,
                                description=f"Significant difference in response when testing SQL injection payloads. This might indicate blind SQL injection vulnerability where attackers can infer database information through response differences, eventually extracting entire database contents.",
                                location=url,
                                evidence=f"Response length changed significantly ({baseline_length} -> {len(response_text)}) with payload: {payload}",
                                recommendation="Use parameterized queries/prepared statements. Implement proper error handling that doesn't expose details. Use ORM frameworks. Validate and sanitize all input.",
                                cvss_score=8.2
                            ))
                            return findings

                except Exception:
                    pass

        except Exception:
            pass

        return findings

    async def _test_form_sqli(self, url: str, form, session) -> List[Finding]:
        """Test forms for SQL injection."""
        findings = []

        try:
            action = form.get('action', '')
            method = form.get('method', 'get').lower()
            form_url = urljoin(url, action) if action else url

            inputs = form.find_all(['input', 'textarea'])
            if not inputs:
                return findings

            # Build test data with SQL injection payload
            test_data = {}
            for inp in inputs:
                name = inp.get('name')
                if name:
                    test_data[name] = "' OR '1'='1"

            # Submit form
            if method == 'post':
                async with session.post(form_url, data=test_data, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    response_text = await response.text()
            else:
                async with session.get(form_url, params=test_data, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    response_text = await response.text()

            # Check for SQL errors
            error_indicators = ["sql syntax", "mysql", "syntax error", "postgresql", "sqlite"]
            for indicator in error_indicators:
                if indicator in response_text.lower():
                    findings.append(Finding(
                        name="SQL Injection in Form",
                        severity=Severity.CRITICAL,
                        description=f"Form is vulnerable to SQL injection. SQL error messages appear when submitting SQL injection payloads. This allows complete database compromise including data theft, modification, and authentication bypass.",
                        location=form_url,
                        evidence=f"SQL error indicator: '{indicator}'",
                        recommendation="Use parameterized queries for all database operations. Never build SQL queries through string concatenation. Implement input validation and sanitization.",
                        cvss_score=9.8
                    ))
                    break

        except Exception:
            pass

        return findings


# ================================================================================
# Tool #13: Subdomain Enumeration
# ================================================================================

class SubdomainEnumerator(SecurityTool):
    """Enumerates subdomains to discover additional attack surface."""

    def __init__(self):
        super().__init__(
            name="Subdomain Enumerator",
            category="Reconnaissance",
            description="Discovers subdomains that could expose additional vulnerabilities"
        )
        self.timeout = 45

    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        domain = self._extract_domain(target)

        # Common subdomain prefixes
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
            'cpanel', 'whm', 'webdisk', 'ns', 'server', 'host', 'blog', 'shop',
            'api', 'dev', 'staging', 'test', 'mobile', 'vpn', 'remote', 'portal'
        ]

        discovered_subdomains = []

        try:
            # Test common subdomains
            tasks = []
            for subdomain in common_subdomains[:10]:  # Limit to 10 for speed
                test_domain = f"{subdomain}.{domain}"
                tasks.append(self._check_subdomain(test_domain))

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for subdomain, result in zip(common_subdomains[:10], results):
                if result and not isinstance(result, Exception):
                    discovered_subdomains.append(f"{subdomain}.{domain}")

            if discovered_subdomains:
                findings.append(Finding(
                    name="Subdomains Discovered",
                    severity=Severity.INFORMATIONAL,
                    description=f"Discovered {len(discovered_subdomains)} subdomains. Each subdomain represents potential attack surface and should be individually assessed for vulnerabilities. Subdomains might run different software versions or have weaker security configurations.",
                    location=domain,
                    evidence=f"Discovered subdomains: {', '.join(discovered_subdomains)}",
                    recommendation="1) Inventory all subdomains and their purposes. 2) Ensure each subdomain follows security best practices. 3) Disable or secure unused subdomains. 4) Implement subdomain monitoring. 5) Apply same security standards across all subdomains.",
                    cvss_score=None
                ))

        except Exception as e:
            pass

        return findings

    async def _check_subdomain(self, subdomain: str) -> bool:
        """Check if subdomain exists."""
        try:
            # Try DNS resolution
            socket.gethostbyname(subdomain)
            return True
        except socket.gaierror:
            return False


# ================================================================================
# Tool #14: WHOIS Information Gatherer
# ================================================================================

class WHOISAnalyzer(SecurityTool):
    """Gathers WHOIS information for security intelligence."""

    def __init__(self):
        super().__init__(
            name="WHOIS Analyzer",
            category="Reconnaissance",
            description="Gathers domain registration and ownership information"
        )
        self.timeout = 20

    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        domain = self._extract_domain(target)

        try:
            # Try to get WHOIS info via socket
            whois_info = await self._get_whois_info(domain)

            if whois_info:
                # Check for privacy protection
                if 'privacy' in whois_info.lower() or 'protected' in whois_info.lower():
                    findings.append(Finding(
                        name="Domain Privacy Protection Enabled",
                        severity=Severity.INFORMATIONAL,
                        description="Domain registration uses privacy protection service. While this protects owner information, it's worth noting for reconnaissance purposes.",
                        location=domain,
                        evidence="Privacy protection detected in WHOIS data",
                        recommendation="This is generally a good security practice. Continue using domain privacy protection.",
                        cvss_score=None
                    ))

                # Extract and report basic info
                findings.append(Finding(
                    name="WHOIS Information Available",
                    severity=Severity.INFORMATIONAL,
                    description=f"Domain registration information was retrieved. Review WHOIS data for accuracy and ensure sensitive information is protected.",
                    location=domain,
                    evidence=f"WHOIS data retrieved for {domain}",
                    recommendation="1) Use domain privacy protection if not already enabled. 2) Keep registration information up to date. 3) Monitor for unauthorized changes. 4) Set up domain lock to prevent unauthorized transfers.",
                    cvss_score=None
                ))

        except Exception as e:
            pass

        return findings

    async def _get_whois_info(self, domain: str) -> str:
        """Get WHOIS information."""
        try:
            import urllib.parse

            whois_server = "whois.iana.org"
            port = 43

            # Create socket connection
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((whois_server, port))
            sock.send(f"{domain}\r\n".encode())

            response = b""
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                response += data

            sock.close()
            return response.decode('utf-8', errors='ignore')

        except Exception:
            return ""
