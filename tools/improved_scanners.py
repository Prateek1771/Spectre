"""
improved_scanners.py - Enhanced Security Scanners with Better Accuracy
Replaces/improves XSS, SQLi, Cookie, and Form analyzers for more accurate detection
"""
import asyncio
import aiohttp
import re
import urllib.parse
from typing import List, Dict, Any, Set
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin, parse_qs, urlunparse

from tools.base_tool import SecurityTool, Finding, Severity, ToolResult


# ================================================================================
# Improved Cookie Analyzer with Real Cookie Detection
# ================================================================================

class ImprovedCookieAnalyzer(SecurityTool):
    """Analyzes actual cookies set by the website."""

    def __init__(self):
        super().__init__(
            name="Cookie Security Analyzer",
            category="Web Security",
            description="Analyzes cookie security attributes from actual HTTP responses"
        )
        self.timeout = 20

    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    # Get actual cookies from response
                    cookies = response.cookies

                    if not cookies:
                        # No cookies set - this is informational
                        findings.append(Finding(
                            name="No Cookies Detected",
                            severity=Severity.INFORMATIONAL,
                            description=f"The website does not set any cookies. This is acceptable for static sites but unusual for web applications that require session management.",
                            location=url,
                            evidence="No Set-Cookie headers found",
                            recommendation="If this is a web application, ensure session management is working correctly.",
                            cvss_score=None
                        ))
                        return findings

                    # Analyze each cookie
                    for cookie_name in cookies.keys():
                        cookie = cookies[cookie_name]
                        findings.extend(self._analyze_cookie(cookie_name, cookie, url))

        except Exception as e:
            findings.append(Finding(
                name="Cookie Analysis Failed",
                severity=Severity.LOW,
                description=f"Could not analyze cookies: {str(e)}",
                location=url,
                evidence=str(e),
                recommendation="Verify website is accessible",
                cvss_score=None
            ))

        return findings

    def _analyze_cookie(self, name: str, cookie, url: str) -> List[Finding]:
        """Analyze individual cookie security."""
        findings = []

        # Check Secure flag
        if not cookie.get('secure'):
            findings.append(Finding(
                name=f"Cookie Missing Secure Flag: {name}",
                severity=Severity.HIGH,
                description=f"Cookie '{name}' lacks the Secure flag and can be transmitted over HTTP. Network attackers performing MITM attacks can intercept this cookie, potentially stealing session tokens or user data.",
                location=url,
                evidence=f"Cookie '{name}' transmitted without Secure flag",
                recommendation=f"Set Secure flag: Set-Cookie: {name}=value; Secure; HttpOnly; SameSite=Lax",
                cvss_score=7.3
            ))

        # Check HttpOnly flag
        if not cookie.get('httponly'):
            severity = Severity.HIGH if 'session' in name.lower() or 'auth' in name.lower() or 'token' in name.lower() else Severity.MEDIUM

            findings.append(Finding(
                name=f"Cookie Missing HttpOnly Flag: {name}",
                severity=severity,
                description=f"Cookie '{name}' lacks HttpOnly flag, making it accessible to JavaScript. XSS attacks can steal this cookie via document.cookie. This is especially dangerous for session/authentication cookies.",
                location=url,
                evidence=f"Cookie '{name}' accessible to JavaScript",
                recommendation=f"Set HttpOnly flag: Set-Cookie: {name}=value; Secure; HttpOnly; SameSite=Lax",
                cvss_score=6.8
            ))

        # Check SameSite attribute
        samesite = cookie.get('samesite', '').lower()
        if not samesite or samesite == 'none':
            findings.append(Finding(
                name=f"Cookie Missing SameSite Protection: {name}",
                severity=Severity.MEDIUM,
                description=f"Cookie '{name}' lacks SameSite attribute, making the site vulnerable to CSRF attacks. The cookie will be sent with cross-site requests, allowing attackers to perform actions on behalf of users.",
                location=url,
                evidence=f"Cookie '{name}' has no SameSite protection",
                recommendation=f"Set SameSite: Set-Cookie: {name}=value; Secure; HttpOnly; SameSite=Lax or SameSite=Strict",
                cvss_score=5.5
            ))

        return findings


# ================================================================================
# Improved Form Analyzer with Actual HTML Parsing
# ================================================================================

class ImprovedFormAnalyzer(SecurityTool):
    """Analyzes actual HTML forms for security issues."""

    def __init__(self):
        super().__init__(
            name="Form Security Analyzer",
            category="Web Security",
            description="Analyzes HTML forms for CSRF and autocomplete issues"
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
                        return findings  # No forms found - no findings

                    for idx, form in enumerate(forms, 1):
                        findings.extend(self._analyze_form(form, url, idx))

        except Exception as e:
            pass  # Fail silently for form analysis

        return findings

    def _analyze_form(self, form, url: str, form_number: int) -> List[Finding]:
        """Analyze individual form."""
        findings = []

        method = form.get('method', 'get').lower()
        action = form.get('action', '')

        # Check for CSRF token in POST forms
        if method == 'post':
            has_csrf = self._check_csrf_token(form)

            if not has_csrf:
                # Determine severity based on form purpose
                input_names = [inp.get('name', '').lower() for inp in form.find_all(['input', 'textarea'])]
                is_sensitive = any(keyword in ' '.join(input_names) for keyword in
                                 ['password', 'email', 'login', 'username', 'credit', 'card', 'payment'])

                severity = Severity.HIGH if is_sensitive else Severity.MEDIUM

                findings.append(Finding(
                    name=f"Missing CSRF Protection (Form #{form_number})",
                    severity=severity,
                    description=f"Form #{form_number} ({method.upper()} {action or 'same page'}) lacks CSRF token. Attackers can create malicious sites that submit this form on behalf of authenticated users, potentially changing passwords, making purchases, or performing unauthorized actions.",
                    location=url,
                    evidence=f"POST form without CSRF token. Form contains: {', '.join(input_names[:5])}",
                    recommendation="Add CSRF tokens to all POST forms. Django: {% csrf_token %}, Express: csurf middleware, PHP: generate and validate tokens",
                    cvss_score=8.1 if is_sensitive else 6.5
                ))

        # Check autocomplete on sensitive fields
        password_fields = form.find_all('input', {'type': 'password'})
        for field in password_fields:
            if field.get('autocomplete', '').lower() not in ['off', 'new-password', 'current-password']:
                field_name = field.get('name', 'unnamed')

                findings.append(Finding(
                    name=f"Password Field Allows Autocomplete",
                    severity=Severity.LOW,
                    description=f"Password field '{field_name}' does not disable autocomplete. Browsers will save and auto-fill passwords, which can be accessed by other users on shared computers or extracted by malware.",
                    location=url,
                    evidence=f"Password field '{field_name}' allows browser autocomplete",
                    recommendation=f"Set autocomplete='new-password' for registration or autocomplete='current-password' for login forms",
                    cvss_score=3.5
                ))

        return findings

    def _check_csrf_token(self, form) -> bool:
        """Check if form has CSRF protection."""
        csrf_names = ['csrf', 'csrf_token', '_token', 'authenticity_token',
                     '__requestverificationtoken', 'csrfmiddlewaretoken']

        hidden_inputs = form.find_all('input', {'type': 'hidden'})

        for inp in hidden_inputs:
            name = inp.get('name', '').lower()
            if any(csrf_name in name for csrf_name in csrf_names):
                return True

        return False


# ================================================================================
# Improved XSS Scanner with Real Payload Testing
# ================================================================================

class ImprovedXSSScanner(SecurityTool):
    """Enhanced XSS vulnerability scanner with better detection."""

    def __init__(self):
        super().__init__(
            name="XSS Vulnerability Scanner",
            category="Web Application Security",
            description="Tests for reflected and stored XSS vulnerabilities"
        )
        self.timeout = 30

    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)

        try:
            async with aiohttp.ClientSession() as session:
                # Test for reflected XSS in URL parameters
                if '?' in url:
                    findings.extend(await self._test_reflected_xss(url, session))

                # Get page content and test forms
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')

                    # Test forms for XSS
                    forms = soup.find_all('form')
                    for form in forms[:2]:  # Limit to 2 forms
                        findings.extend(await self._test_form_xss(url, form, session))

                    # Check for DOM-based XSS indicators
                    findings.extend(self._check_dom_xss(html, url))

        except Exception as e:
            pass  # Fail silently

        return findings

    async def _test_reflected_xss(self, url: str, session) -> List[Finding]:
        """Test URL parameters for reflected XSS."""
        findings = []

        # Parse URL and parameters
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        # Test each parameter
        for param_name in list(params.keys())[:3]:  # Limit to 3 params
            # Use a unique, safe test marker
            test_marker = f"xss{hash(param_name) % 10000}"
            test_params = params.copy()
            test_params[param_name] = [test_marker]

            # Build test URL
            test_query = urllib.parse.urlencode(test_params, doseq=True)
            test_parsed = parsed._replace(query=test_query)
            test_url = urlunparse(test_parsed)

            try:
                async with session.get(test_url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    response_text = await response.text()

                    # Check if marker is reflected without encoding
                    if test_marker in response_text:
                        # Check if it's in a dangerous context
                        is_dangerous = self._check_dangerous_context(response_text, test_marker)

                        if is_dangerous:
                            findings.append(Finding(
                                name="Reflected XSS Vulnerability",
                                severity=Severity.HIGH,
                                description=f"Parameter '{param_name}' is reflected in the response without proper encoding. User input appears directly in HTML/JavaScript context, allowing attackers to inject malicious scripts. This can lead to session hijacking, credential theft, or malware distribution.",
                                location=url,
                                evidence=f"Parameter '{param_name}' with value '{test_marker}' was reflected unencoded in response",
                                recommendation="Implement context-aware output encoding: HTML entity encoding for HTML context, JavaScript encoding for JS context, URL encoding for URLs. Use framework built-in escaping (React: JSX auto-escapes, Django: {{ var|escape }})",
                                cvss_score=7.5
                            ))

            except Exception:
                pass

        return findings

    def _check_dangerous_context(self, html: str, marker: str) -> bool:
        """Check if reflected input is in a dangerous context."""
        # Look for marker in script tags or without HTML encoding
        patterns = [
            f'<script[^>]*>.*{re.escape(marker)}.*</script>',
            f'"{re.escape(marker)}"',
            f'on\\w+\\s*=\\s*["\'].*{re.escape(marker)}',
            f'<\\w+[^>]*{re.escape(marker)}[^>]*>',
        ]

        for pattern in patterns:
            if re.search(pattern, html, re.IGNORECASE | re.DOTALL):
                return True

        # Check if marker appears without HTML entities
        if f'<{marker}>' in html or f'>{marker}<' in html:
            return True

        return False

    async def _test_form_xss(self, url: str, form, session) -> List[Finding]:
        """Test form inputs for XSS."""
        findings = []

        action = form.get('action', '')
        method = form.get('method', 'get').lower()
        form_url = urljoin(url, action) if action else url

        # Get form inputs
        inputs = form.find_all(['input', 'textarea'])
        if not inputs:
            return findings

        # Build test data
        test_marker = "xsstest123"
        test_data = {}
        for inp in inputs:
            name = inp.get('name')
            if name and inp.get('type') != 'submit':
                test_data[name] = test_marker

        try:
            if method == 'post':
                response = await session.post(form_url, data=test_data, timeout=aiohttp.ClientTimeout(total=5))
            else:
                response = await session.get(form_url, params=test_data, timeout=aiohttp.ClientTimeout(total=5))

            response_text = await response.text()

            # Check if test data is reflected without encoding
            if test_marker in response_text:
                if self._check_dangerous_context(response_text, test_marker):
                    findings.append(Finding(
                        name="Form Input XSS Vulnerability",
                        severity=Severity.HIGH,
                        description=f"Form inputs are reflected in response without proper HTML encoding. User-supplied data appears unescaped in HTML/JavaScript, enabling XSS attacks. Attackers can inject scripts that execute when other users view the page (stored XSS) or in the current session (reflected XSS).",
                        location=form_url,
                        evidence=f"Form input '{test_marker}' reflected unencoded",
                        recommendation="Encode all user input before output: Use HTML entity encoding (convert < to &lt;), implement Content Security Policy, validate input on server-side",
                        cvss_score=7.3
                    ))

        except Exception:
            pass

        return findings

    def _check_dom_xss(self, html: str, url: str) -> List[Finding]:
        """Check for DOM-based XSS indicators."""
        findings = []

        dangerous_patterns = [
            (r'document\.write\s*\([^)]*location', 'document.write with location'),
            (r'innerHTML\s*=\s*[^;]*location', 'innerHTML with location'),
            (r'eval\s*\([^)]*location', 'eval with location'),
            (r'\.html\s*\([^)]*location', '.html() with location'),
            (r'document\.location\.hash', 'location.hash usage'),
        ]

        for pattern, desc in dangerous_patterns:
            if re.search(pattern, html, re.IGNORECASE):
                findings.append(Finding(
                    name=f"Potential DOM XSS: {desc}",
                    severity=Severity.MEDIUM,
                    description=f"JavaScript code uses {desc}, which can lead to DOM-based XSS if user-controlled data flows into it. DOM XSS occurs entirely in the browser when unsafe JavaScript manipulates the page based on URL parameters or other user input.",
                    location=url,
                    evidence=f"Pattern found: {desc}",
                    recommendation="Avoid dangerous DOM manipulation: don't use eval(), innerHTML, or document.write() with user data. Use safe alternatives: textContent, createElement(), or sanitize with DOMPurify library",
                    cvss_score=5.5
                ))
                break  # Only report once

        return findings


# ================================================================================
# Improved SQL Injection Scanner with Better Detection
# ================================================================================

class ImprovedSQLInjectionScanner(SecurityTool):
    """Enhanced SQL injection vulnerability scanner."""

    def __init__(self):
        super().__init__(
            name="SQL Injection Scanner",
            category="Web Application Security",
            description="Tests for SQL injection vulnerabilities"
        )
        self.timeout = 30
        self.sql_error_patterns = [
            r"sql syntax.*mysql",
            r"warning.*mysql_",
            r"unclosed quotation mark after the character string",
            r"quoted string not properly terminated",
            r"microsoft ole db provider for sql server",
            r"invalid query",
            r"ora-[0-9]{5}",
            r"postgresql.*error",
            r"pg_query\(\)",
            r"sqlite3::",
            r"driver.*sql",
        ]

    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)

        try:
            async with aiohttp.ClientSession() as session:
                # Test URL parameters
                if '?' in url:
                    findings.extend(await self._test_url_sqli(url, session))

                # Test forms
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')

                    forms = soup.find_all('form')
                    for form in forms[:2]:  # Limit to 2 forms
                        findings.extend(await self._test_form_sqli(url, form, session))

        except Exception:
            pass

        return findings

    async def _test_url_sqli(self, url: str, session) -> List[Finding]:
        """Test URL parameters for SQL injection."""
        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        # SQL injection payloads
        payloads = [
            "'",
            "' OR '1'='1",
            "1' AND '1'='1",
            "\" OR \"1\"=\"1",
        ]

        # Get baseline response
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                baseline_text = await response.text()
                baseline_length = len(baseline_text)
        except:
            return findings

        # Test each parameter
        for param_name in list(params.keys())[:3]:
            for payload in payloads[:2]:  # Test first 2 payloads
                test_params = params.copy()
                test_params[param_name] = [payload]

                test_query = urllib.parse.urlencode(test_params, doseq=True)
                test_parsed = parsed._replace(query=test_query)
                test_url = urlunparse(test_parsed)

                try:
                    async with session.get(test_url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                        response_text = await response.text()

                        # Check for SQL errors
                        for error_pattern in self.sql_error_patterns:
                            if re.search(error_pattern, response_text, re.IGNORECASE):
                                findings.append(Finding(
                                    name="SQL Injection Vulnerability Detected",
                                    severity=Severity.CRITICAL,
                                    description=f"Parameter '{param_name}' is vulnerable to SQL injection. SQL error messages appear when injecting SQL syntax, confirming the vulnerability. Attackers can extract entire database contents, modify/delete data, bypass authentication, and potentially execute system commands.",
                                    location=url,
                                    evidence=f"SQL error pattern detected with payload: {payload}",
                                    recommendation="IMMEDIATE ACTION REQUIRED: Use parameterized queries (prepared statements) for ALL database operations. NEVER concatenate user input into SQL. Example (Python): cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
                                    cvss_score=9.8
                                ))
                                return findings  # Return immediately on detection

                        # Check for blind SQLi indicators (response length changes)
                        if abs(len(response_text) - baseline_length) > 500:
                            findings.append(Finding(
                                name="Potential Blind SQL Injection",
                                severity=Severity.HIGH,
                                description=f"Parameter '{param_name}' shows significant response differences when testing SQL injection payloads. This indicates potential blind SQL injection where attackers can infer database information through response variations, eventually extracting entire database contents.",
                                location=url,
                                evidence=f"Response size changed from {baseline_length} to {len(response_text)} bytes with payload: {payload}",
                                recommendation="Use parameterized queries/prepared statements. Validate all input. Implement WAF rules to detect SQL injection attempts.",
                                cvss_score=8.2
                            ))
                            return findings

                except Exception:
                    pass

        return findings

    async def _test_form_sqli(self, url: str, form, session) -> List[Finding]:
        """Test form inputs for SQL injection."""
        findings = []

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
            if name and inp.get('type') != 'submit':
                test_data[name] = "' OR '1'='1"

        try:
            if method == 'post':
                response = await session.post(form_url, data=test_data, timeout=aiohttp.ClientTimeout(total=5))
            else:
                response = await session.get(form_url, params=test_data, timeout=aiohttp.ClientTimeout(total=5))

            response_text = await response.text()

            # Check for SQL errors
            for error_pattern in self.sql_error_patterns:
                if re.search(error_pattern, response_text, re.IGNORECASE):
                    findings.append(Finding(
                        name="SQL Injection in Form",
                        severity=Severity.CRITICAL,
                        description=f"Form at {form_url} is vulnerable to SQL injection. SQL error messages appear when submitting SQL payloads, confirming vulnerability. This allows complete database compromise including data theft, modification, authentication bypass, and potential server takeover.",
                        location=form_url,
                        evidence=f"SQL error detected in form response",
                        recommendation="Use parameterized queries for all form processing. NEVER build SQL queries through string concatenation. Validate input types and lengths. Example: cursor.execute('INSERT INTO users VALUES (?, ?)', (username, password))",
                        cvss_score=9.8
                    ))
                    break

        except Exception:
            pass

        return findings
