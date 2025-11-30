"""
security_headers.py - Real HTTP Security Headers Analyzer
Checks for presence and configuration of security headers
"""
import asyncio
import aiohttp
from typing import List, Dict, Any

from tools.base_tool import SecurityTool, Finding, Severity


class SecurityHeadersAnalyzer(SecurityTool):
    """Analyzes HTTP security headers."""
    
    def __init__(self):
        super().__init__(
            name="Security Headers Analyzer",
            category="Web Security",
            description="Checks for presence and proper configuration of security headers"
        )
        self.timeout = 20
        
        # Define required headers and their details
        self.required_headers = {
            'Strict-Transport-Security': {
                'severity': Severity.HIGH,
                'description': 'HSTS (HTTP Strict Transport Security) header is missing. This header forces browsers to only connect via HTTPS, preventing protocol downgrade attacks and cookie hijacking. Without it, users can be redirected to HTTP versions of your site.',
                'recommendation': 'Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
                'cvss': 7.4
            },
            'X-Frame-Options': {
                'severity': Severity.MEDIUM,
                'description': 'X-Frame-Options header is missing, making the site vulnerable to clickjacking attacks. Attackers can embed your site in an iframe and trick users into clicking hidden elements, potentially leading to unauthorized actions.',
                'recommendation': 'Add header: X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN',
                'cvss': 5.3
            },
            'X-Content-Type-Options': {
                'severity': Severity.MEDIUM,
                'description': 'X-Content-Type-Options header is missing. Without this, browsers may MIME-sniff content and execute files in unexpected ways, potentially leading to XSS attacks. This header prevents browsers from interpreting files as a different MIME type.',
                'recommendation': 'Add header: X-Content-Type-Options: nosniff',
                'cvss': 5.0
            },
            'Content-Security-Policy': {
                'severity': Severity.HIGH,
                'description': 'Content-Security-Policy (CSP) header is missing. CSP is a critical defense against XSS attacks by controlling which resources can load. Without it, attackers can inject malicious scripts that execute in users\' browsers.',
                'recommendation': 'Add header: Content-Security-Policy: default-src \'self\'; script-src \'self\' \'unsafe-inline\'; object-src \'none\'',
                'cvss': 6.5
            },
            'X-XSS-Protection': {
                'severity': Severity.LOW,
                'description': 'X-XSS-Protection header is missing or not properly configured. While modern browsers have built-in XSS filters, this header ensures legacy browser protection against reflected XSS attacks.',
                'recommendation': 'Add header: X-XSS-Protection: 1; mode=block',
                'cvss': 4.0
            },
            'Referrer-Policy': {
                'severity': Severity.LOW,
                'description': 'Referrer-Policy header is missing. Without this, the full URL (including query parameters) may be sent in the Referer header to external sites, potentially leaking sensitive information like session tokens or user IDs.',
                'recommendation': 'Add header: Referrer-Policy: strict-origin-when-cross-origin',
                'cvss': 3.5
            },
            'Permissions-Policy': {
                'severity': Severity.LOW,
                'description': 'Permissions-Policy header is missing. This header controls which browser features and APIs can be used, preventing malicious code from accessing camera, microphone, geolocation, etc.',
                'recommendation': 'Add header: Permissions-Policy: geolocation=(), microphone=(), camera=()',
                'cvss': 3.0
            }
        }
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        """Execute security headers analysis."""
        findings = []
        url = self._normalize_url(target)
        
        try:
            # Fetch headers from the website
            headers = await self._fetch_headers(url)
            
            # Check each required header
            for header_name, header_info in self.required_headers.items():
                if not self._header_exists(headers, header_name):
                    findings.append(Finding(
                        name=f"Missing Security Header: {header_name}",
                        severity=header_info['severity'],
                        description=header_info['description'],
                        location=url,
                        evidence=f"Header '{header_name}' not found in response",
                        recommendation=header_info['recommendation'],
                        cvss_score=header_info['cvss']
                    ))
                else:
                    # Header exists, check configuration
                    header_value = self._get_header_value(headers, header_name)
                    config_findings = self._check_header_configuration(
                        header_name, header_value, url
                    )
                    findings.extend(config_findings)
            
            # Check for insecure headers
            insecure_findings = self._check_insecure_headers(headers, url)
            findings.extend(insecure_findings)
            
        except Exception as e:
            findings.append(Finding(
                name="Unable to Fetch Headers",
                severity=Severity.MEDIUM,
                description=f"Could not fetch HTTP headers from {url}. This might indicate the site is down, blocking requests, or has networking issues. Unable to analyze security headers without access.",
                location=url,
                evidence=f"Error: {str(e)}",
                recommendation="Verify the URL is correct and the site is accessible. Check firewall and rate limiting settings.",
                cvss_score=5.0
            ))
        
        return findings
    
    async def _fetch_headers(self, url: str) -> Dict[str, str]:
        """Fetch HTTP headers from URL."""
        async with aiohttp.ClientSession() as session:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=10),
                allow_redirects=True,
                headers={'User-Agent': 'SecurityScanner/1.0'}
            ) as response:
                # Convert headers to dict (case-insensitive)
                return {k.lower(): v for k, v in response.headers.items()}
    
    def _header_exists(self, headers: Dict[str, str], header_name: str) -> bool:
        """Check if header exists (case-insensitive)."""
        return header_name.lower() in headers
    
    def _get_header_value(self, headers: Dict[str, str], header_name: str) -> str:
        """Get header value (case-insensitive)."""
        return headers.get(header_name.lower(), '')
    
    def _check_header_configuration(
        self, header_name: str, header_value: str, url: str
    ) -> List[Finding]:
        """Check if header is properly configured."""
        findings = []
        
        if header_name == 'Strict-Transport-Security':
            # Check HSTS configuration
            if 'max-age' not in header_value.lower():
                findings.append(Finding(
                    name="Weak HSTS Configuration",
                    severity=Severity.MEDIUM,
                    description="HSTS header is present but missing 'max-age' directive. The max-age directive specifies how long browsers should remember to only use HTTPS. Without it, the header has no effect.",
                    location=url,
                    evidence=f"Current value: {header_value}",
                    recommendation="Add max-age directive: Strict-Transport-Security: max-age=31536000",
                    cvss_score=5.0
                ))
            elif 'includesubdomains' not in header_value.lower():
                findings.append(Finding(
                    name="HSTS Not Applied to Subdomains",
                    severity=Severity.LOW,
                    description="HSTS header does not include 'includeSubDomains' directive. Subdomains may still be accessible over HTTP, creating a security gap where attackers can target subdomains.",
                    location=url,
                    evidence=f"Current value: {header_value}",
                    recommendation="Add includeSubDomains: Strict-Transport-Security: max-age=31536000; includeSubDomains",
                    cvss_score=4.0
                ))
        
        elif header_name == 'Content-Security-Policy':
            # Check CSP configuration
            if 'unsafe-inline' in header_value.lower() and 'script-src' in header_value.lower():
                findings.append(Finding(
                    name="Weak Content Security Policy",
                    severity=Severity.MEDIUM,
                    description="CSP header allows 'unsafe-inline' for scripts, which significantly weakens XSS protection. Inline scripts can still execute, defeating much of CSP's purpose. This allows attackers to inject script tags directly into HTML.",
                    location=url,
                    evidence=f"Current value: {header_value}",
                    recommendation="Remove 'unsafe-inline' and use nonces or hashes for inline scripts. Example: script-src 'self' 'nonce-random123'",
                    cvss_score=5.5
                ))
            
            if 'unsafe-eval' in header_value.lower():
                findings.append(Finding(
                    name="CSP Allows Eval",
                    severity=Severity.MEDIUM,
                    description="CSP header allows 'unsafe-eval', permitting use of eval() and similar functions. These functions can execute arbitrary strings as code, making XSS exploitation easier.",
                    location=url,
                    evidence=f"Current value: {header_value}",
                    recommendation="Remove 'unsafe-eval' from CSP. Refactor code to avoid eval() and Function() constructors.",
                    cvss_score=5.0
                ))
        
        elif header_name == 'X-Frame-Options':
            # Check X-Frame-Options value
            value_lower = header_value.lower()
            if value_lower not in ['deny', 'sameorigin']:
                findings.append(Finding(
                    name="Weak X-Frame-Options Configuration",
                    severity=Severity.LOW,
                    description=f"X-Frame-Options header has value '{header_value}' which may not provide adequate protection. Only 'DENY' or 'SAMEORIGIN' are recommended values.",
                    location=url,
                    evidence=f"Current value: {header_value}",
                    recommendation="Set to 'DENY' (prevent all framing) or 'SAMEORIGIN' (allow same-origin framing only)",
                    cvss_score=4.0
                ))
        
        return findings
    
    def _check_insecure_headers(self, headers: Dict[str, str], url: str) -> List[Finding]:
        """Check for headers that reveal too much information."""
        findings = []
        
        # Check Server header
        if 'server' in headers:
            server_value = headers['server']
            # Check if it reveals version info
            if any(char.isdigit() for char in server_value):
                findings.append(Finding(
                    name="Server Version Disclosure",
                    severity=Severity.LOW,
                    description=f"Server header reveals version information: '{server_value}'. While not directly exploitable, this helps attackers identify known vulnerabilities in specific versions. Version disclosure aids reconnaissance for targeted attacks.",
                    location=url,
                    evidence=f"Server: {server_value}",
                    recommendation="Configure web server to hide version info. For nginx: server_tokens off; For Apache: ServerTokens Prod",
                    cvss_score=3.0
                ))
        
        # Check X-Powered-By header
        if 'x-powered-by' in headers:
            powered_by = headers['x-powered-by']
            findings.append(Finding(
                name="Technology Stack Disclosure",
                severity=Severity.LOW,
                description=f"X-Powered-By header reveals technology stack: '{powered_by}'. This information helps attackers identify potential vulnerabilities specific to the framework or platform you're using.",
                location=url,
                evidence=f"X-Powered-By: {powered_by}",
                recommendation="Remove X-Powered-By header. For Express.js: app.disable('x-powered-by'); For PHP: expose_php = Off",
                cvss_score=2.5
            ))
        
        return findings
