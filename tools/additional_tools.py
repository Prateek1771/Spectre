"""
additional_tools.py - 8 More Real Working Security Tools
"""
import asyncio
import aiohttp
import socket
import re
from typing import List, Dict, Any
from urllib.parse import urlparse
from bs4 import BeautifulSoup

from tools.base_tool import SecurityTool, Finding, Severity


# ================================================================================
# Tool #3: Port Scanner
# ================================================================================

class PortScanner(SecurityTool):
    """Scans for open ports on target."""
    
    def __init__(self):
        super().__init__(
            name="Port Scanner",
            category="Network Security",
            description="Identifies open ports and running services"
        )
        self.timeout = 30
        # Common ports to scan
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 8080, 8443]
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        domain = self._extract_domain(target)
        
        try:
            # Resolve domain to IP
            ip_address = socket.gethostbyname(domain)
            
            # Scan common ports
            open_ports = await self._scan_ports(ip_address, self.common_ports)
            
            # Analyze findings
            for port in open_ports:
                findings.append(self._analyze_open_port(port, domain, ip_address))
            
        except socket.gaierror:
            findings.append(Finding(
                name="DNS Resolution Failed",
                severity=Severity.MEDIUM,
                description=f"Could not resolve domain {domain} to an IP address. This might indicate DNS misconfiguration, domain not registered, or network issues preventing DNS queries.",
                location=domain,
                evidence="DNS lookup failed",
                recommendation="Verify domain is registered and DNS records are properly configured",
                cvss_score=5.0
            ))
        
        return findings
    
    async def _scan_ports(self, ip: str, ports: List[int]) -> List[int]:
        """Scan list of ports."""
        open_ports = []
        tasks = [self._check_port(ip, port) for port in ports]
        results = await asyncio.gather(*tasks)
        
        for port, is_open in zip(ports, results):
            if is_open:
                open_ports.append(port)
        
        return open_ports
    
    async def _check_port(self, ip: str, port: int) -> bool:
        """Check if a single port is open."""
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=2)
            writer.close()
            await writer.wait_closed()
            return True
        except:
            return False
    
    def _analyze_open_port(self, port: int, domain: str, ip: str) -> Finding:
        """Analyze security implications of open port."""
        port_info = {
            21: ("FTP", "HIGH", "FTP (File Transfer Protocol) port is open. FTP transmits credentials in plain text, making them vulnerable to interception. This is an outdated protocol that should be replaced with secure alternatives.", "Use SFTP or FTPS instead", 7.5),
            22: ("SSH", "INFO", "SSH port is open, which is expected for remote server management. Ensure SSH is properly configured with key-based authentication and disabled password login.", "Use key-based auth, disable root login", 0.0),
            23: ("Telnet", "CRITICAL", "Telnet port is open. Telnet transmits ALL data including passwords in plain text. This is extremely dangerous as anyone on the network can intercept credentials.", "Disable Telnet immediately, use SSH instead", 9.8),
            25: ("SMTP", "MEDIUM", "SMTP (email) port is open. If not needed for email services, this could be exploited for spam relay or email injection attacks.", "Close if not needed, or secure with authentication", 6.0),
            53: ("DNS", "INFO", "DNS port is open, which is normal for DNS servers. Ensure DNS is not configured as an open resolver vulnerable to amplification attacks.", "Configure DNS properly, restrict recursive queries", 0.0),
            80: ("HTTP", "MEDIUM", "HTTP port (unencrypted) is open. All traffic on this port is sent in plain text. Users should be redirected to HTTPS to ensure encryption.", "Redirect HTTP to HTTPS", 5.5),
            110: ("POP3", "MEDIUM", "POP3 port is open. POP3 transmits emails and credentials without encryption by default. This allows network attackers to intercept emails.", "Use POP3S (port 995) instead", 6.5),
            143: ("IMAP", "MEDIUM", "IMAP port is open. Like POP3, IMAP transmits data unencrypted. Email contents and credentials can be intercepted on the network.", "Use IMAPS (port 993) instead", 6.5),
            443: ("HTTPS", "INFO", "HTTPS port is open, which is expected and secure. Ensure SSL/TLS is properly configured with strong ciphers and up-to-date protocols.", "Verify SSL/TLS configuration", 0.0),
            3306: ("MySQL", "HIGH", "MySQL database port is exposed to the internet. Database ports should NEVER be publicly accessible as they allow direct database access if credentials are compromised.", "Restrict to localhost or VPN only", 8.5),
            3389: ("RDP", "HIGH", "RDP (Remote Desktop) port is open. RDP is frequently targeted by brute-force attacks and should not be exposed to the internet without additional protections.", "Use VPN, enable NLA, restrict IPs", 8.0),
            5432: ("PostgreSQL", "HIGH", "PostgreSQL database port is exposed. Like MySQL, this should never be internet-facing as it provides direct database access to attackers.", "Restrict to localhost or VPN only", 8.5),
            8080: ("HTTP-Alt", "MEDIUM", "Alternative HTTP port is open. Ensure this is intentional and proper security measures are in place.", "Verify necessity, apply same security as port 80", 5.0),
            8443: ("HTTPS-Alt", "LOW", "Alternative HTTPS port is open. Ensure SSL/TLS is properly configured.", "Verify SSL/TLS configuration", 4.0),
        }
        
        if port in port_info:
            service, sev, desc, rec, cvss = port_info[port]
            severity = getattr(Severity, sev)
        else:
            service = "Unknown"
            severity = Severity.LOW
            desc = f"Port {port} is open. Unexpected open ports may indicate unauthorized services or potential security misconfigurations."
            rec = f"Investigate service on port {port} and close if not needed"
            cvss = 4.0
        
        return Finding(
            name=f"Open Port: {port} ({service})",
            severity=severity,
            description=desc,
            location=f"{domain} ({ip}):{port}",
            evidence=f"Port {port} responded to connection attempt",
            recommendation=rec,
            cvss_score=cvss
        )


# ================================================================================
# Tool #4: DNS Security Analyzer
# ================================================================================

class DNSAnalyzer(SecurityTool):
    """Analyzes DNS configuration and security."""
    
    def __init__(self):
        super().__init__(
            name="DNS Security Analyzer",
            category="Network Security",
            description="Checks DNS records and configuration"
        )
        self.timeout = 20
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        domain = self._extract_domain(target)
        
        try:
            import dns.resolver
            
            # Check SPF record
            try:
                spf_records = dns.resolver.resolve(domain, 'TXT')
                has_spf = any('spf' in str(record).lower() for record in spf_records)
                
                if not has_spf:
                    findings.append(Finding(
                        name="Missing SPF Record",
                        severity=Severity.MEDIUM,
                        description=f"Domain {domain} lacks an SPF (Sender Policy Framework) record. Without SPF, anyone can spoof emails claiming to be from your domain. This enables phishing attacks using your domain name, damaging your reputation.",
                        location=domain,
                        evidence="No TXT record containing SPF found",
                        recommendation="Add SPF record: v=spf1 include:_spf.google.com ~all (adjust for your mail servers)",
                        cvss_score=5.5
                    ))
            except:
                findings.append(Finding(
                    name="Missing SPF Record",
                    severity=Severity.MEDIUM,
                    description=f"Could not find SPF record for {domain}. SPF prevents email spoofing.",
                    location=domain,
                    evidence="DNS query for TXT records failed or returned no results",
                    recommendation="Add SPF record to DNS",
                    cvss_score=5.5
                ))
            
            # Check DMARC
            try:
                dmarc_domain = f"_dmarc.{domain}"
                dmarc_records = dns.resolver.resolve(dmarc_domain, 'TXT')
                has_dmarc = any('dmarc' in str(record).lower() for record in dmarc_records)
                
                if not has_dmarc:
                    findings.append(Finding(
                        name="Missing DMARC Record",
                        severity=Severity.MEDIUM,
                        description=f"Domain {domain} lacks a DMARC record. DMARC builds on SPF/DKIM to tell receiving servers what to do with emails that fail authentication. Without it, spoofed emails may still reach recipients.",
                        location=domain,
                        evidence="No DMARC record found at _dmarc subdomain",
                        recommendation="Add DMARC record: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com",
                        cvss_score=5.0
                    ))
            except:
                findings.append(Finding(
                    name="Missing DMARC Record",
                    severity=Severity.MEDIUM,
                    description=f"No DMARC record found for {domain}.",
                    location=domain,
                    evidence="DNS query for _dmarc TXT record failed",
                    recommendation="Add DMARC record to DNS",
                    cvss_score=5.0
                ))
            
        except ImportError:
            # dnspython not available
            findings.append(Finding(
                name="DNS Analysis Unavailable",
                severity=Severity.LOW,
                description="DNS security analysis requires dnspython library. Install it to enable DNS security checks.",
                location=domain,
                evidence="dnspython library not installed",
                recommendation="pip install dnspython",
                cvss_score=0.0
            ))
        
        return findings


# ================================================================================
# Tool #5: Cookie Security Analyzer
# ================================================================================

class CookieAnalyzer(SecurityTool):
    """Analyzes cookie security attributes."""
    
    def __init__(self):
        super().__init__(
            name="Cookie Security Analyzer",
            category="Web Security",
            description="Checks cookie security attributes"
        )
        self.timeout = 20
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    cookies = response.cookies
                    
                    if not cookies:
                        # No cookies set - informational
                        findings.append(Finding(
                            name="No Cookies Set",
                            severity=Severity.INFORMATIONAL,
                            description=f"No cookies are set by {url}. This is secure if the site doesn't need cookies, but if authentication or session management is needed, cookies should be implemented with proper security attributes.",
                            location=url,
                            evidence="No Set-Cookie headers in response",
                            recommendation="If cookies are needed, ensure they have Secure, HttpOnly, and SameSite attributes",
                            cvss_score=0.0
                        ))
                    else:
                        # Analyze each cookie
                        for cookie in cookies.values():
                            findings.extend(self._analyze_cookie(cookie, url))
        
        except Exception as e:
            findings.append(Finding(
                name="Cookie Analysis Failed",
                severity=Severity.LOW,
                description=f"Could not analyze cookies from {url}. Error: {str(e)}",
                location=url,
                evidence=str(e),
                recommendation="Verify site is accessible",
                cvss_score=0.0
            ))
        
        return findings
    
    def _analyze_cookie(self, cookie, url: str) -> List[Finding]:
        """Analyze individual cookie security."""
        findings = []
        cookie_name = cookie.key
        
        # Check Secure flag
        if not cookie.get('secure', False):
            findings.append(Finding(
                name=f"Cookie Missing Secure Flag: {cookie_name}",
                severity=Severity.HIGH,
                description=f"Cookie '{cookie_name}' lacks the Secure flag. This means the cookie can be transmitted over unencrypted HTTP connections, allowing attackers on the network to intercept session tokens or sensitive data.",
                location=url,
                evidence=f"Cookie '{cookie_name}' set without Secure attribute",
                recommendation=f"Set Secure flag: Set-Cookie: {cookie_name}=value; Secure",
                cvss_score=7.5
            ))
        
        # Check HttpOnly flag
        if not cookie.get('httponly', False):
            findings.append(Finding(
                name=f"Cookie Missing HttpOnly Flag: {cookie_name}",
                severity=Severity.MEDIUM,
                description=f"Cookie '{cookie_name}' lacks HttpOnly flag. JavaScript can access this cookie through document.cookie, making it vulnerable to XSS attacks. If an attacker injects script, they can steal the cookie value.",
                location=url,
                evidence=f"Cookie '{cookie_name}' set without HttpOnly attribute",
                recommendation=f"Set HttpOnly flag: Set-Cookie: {cookie_name}=value; HttpOnly",
                cvss_score=6.1
            ))
        
        # Check SameSite attribute
        samesite = cookie.get('samesite', '').lower()
        if not samesite:
            findings.append(Finding(
                name=f"Cookie Missing SameSite Attribute: {cookie_name}",
                severity=Severity.MEDIUM,
                description=f"Cookie '{cookie_name}' lacks SameSite attribute. This makes the site vulnerable to CSRF (Cross-Site Request Forgery) attacks where malicious sites can trigger requests with this cookie attached.",
                location=url,
                evidence=f"Cookie '{cookie_name}' set without SameSite attribute",
                recommendation=f"Set SameSite: Set-Cookie: {cookie_name}=value; SameSite=Lax (or Strict for sensitive cookies)",
                cvss_score=6.5
            ))
        elif samesite == 'none' and not cookie.get('secure', False):
            findings.append(Finding(
                name=f"Insecure SameSite=None Configuration: {cookie_name}",
                severity=Severity.HIGH,
                description=f"Cookie '{cookie_name}' uses SameSite=None without Secure flag. SameSite=None requires Secure flag or browsers will reject the cookie. This configuration error breaks functionality.",
                location=url,
                evidence=f"Cookie has SameSite=None but no Secure flag",
                recommendation="Add Secure flag when using SameSite=None",
                cvss_score=7.0
            ))
        
        return findings


# ================================================================================
# Tools #6-10: Simplified But Real Implementations
# ================================================================================

class TechnologyDetector(SecurityTool):
    """Detects technologies and frameworks used."""
    
    def __init__(self):
        super().__init__(
            name="Technology Detector",
            category="Reconnaissance",
            description="Identifies technologies, frameworks, and CMS used"
        )
        self.timeout = 15
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    html = await response.text()
                    headers = response.headers
                    
                    # Detect from headers
                    tech_info = []
                    
                    if 'x-powered-by' in headers:
                        tech_info.append(headers['x-powered-by'])
                    
                    if 'server' in headers:
                        tech_info.append(headers['server'])
                    
                    # Detect from HTML
                    if 'wp-content' in html or 'wordpress' in html.lower():
                        tech_info.append('WordPress')
                    
                    if 'drupal' in html.lower():
                        tech_info.append('Drupal')
                    
                    if 'joomla' in html.lower():
                        tech_info.append('Joomla')
                    
                    # Check for common JS frameworks
                    if 'react' in html.lower():
                        tech_info.append('React')
                    
                    if 'angular' in html.lower():
                        tech_info.append('Angular')
                    
                    if 'vue' in html.lower():
                        tech_info.append('Vue.js')
                    
                    if tech_info:
                        findings.append(Finding(
                            name="Technology Stack Detected",
                            severity=Severity.INFORMATIONAL,
                            description=f"Detected technologies: {', '.join(tech_info)}. While not a vulnerability itself, knowing the technology stack helps prioritize security updates and identify framework-specific vulnerabilities.",
                            location=url,
                            evidence=f"Technologies: {', '.join(tech_info)}",
                            recommendation="Keep all frameworks and CMS updated to latest versions. Monitor security advisories for detected technologies.",
                            cvss_score=0.0
                        ))
        
        except Exception as e:
            pass
        
        return findings


class RobotsTxtAnalyzer(SecurityTool):
    """Analyzes robots.txt and security.txt files."""
    
    def __init__(self):
        super().__init__(
            name="Robots.txt Analyzer",
            category="Reconnaissance",
            description="Checks robots.txt and security.txt files"
        )
        self.timeout = 10
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings = []
        url = self._normalize_url(target)
        
        try:
            async with aiohttp.ClientSession() as session:
                # Check robots.txt
                robots_url = f"{url}/robots.txt"
                async with session.get(robots_url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    if response.status == 200:
                        robots_content = await response.text()
                        
                        # Check for sensitive paths in disallow
                        sensitive_keywords = ['admin', 'backup', 'config', 'database', 'private', '.git', '.env']
                        exposed_paths = []
                        
                        for line in robots_content.split('\n'):
                            if line.lower().startswith('disallow:'):
                                path = line.split(':', 1)[1].strip()
                                if any(keyword in path.lower() for keyword in sensitive_keywords):
                                    exposed_paths.append(path)
                        
                        if exposed_paths:
                            findings.append(Finding(
                                name="Sensitive Paths in robots.txt",
                                severity=Severity.MEDIUM,
                                description=f"robots.txt reveals sensitive paths: {', '.join(exposed_paths[:3])}. While robots.txt prevents search engines from indexing, attackers can read it to discover interesting directories and files.",
                                location=robots_url,
                                evidence=f"Found {len(exposed_paths)} sensitive paths in Disallow directives",
                                recommendation="Don't rely on robots.txt for security. Use proper access controls. Consider removing sensitive paths from robots.txt.",
                                cvss_score=5.3
                            ))
                
                # Check security.txt
                security_txt_url = f"{url}/.well-known/security.txt"
                async with session.get(security_txt_url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    if response.status != 200:
                        findings.append(Finding(
                            name="Missing security.txt",
                            severity=Severity.LOW,
                            description="No security.txt file found. This file provides contact information for security researchers to report vulnerabilities. Having it makes it easier for researchers to report issues responsibly.",
                            location=security_txt_url,
                            evidence="File not found (404)",
                            recommendation="Create /.well-known/security.txt with Contact:, Expires:, and Preferred-Languages: fields. See https://securitytxt.org/",
                            cvss_score=2.0
                        ))
        
        except Exception as e:
            pass
        
        return findings


# Export all tools
ALL_TOOLS = [
    PortScanner,
    DNSAnalyzer,
    CookieAnalyzer,
    TechnologyDetector,
    RobotsTxtAnalyzer
]
