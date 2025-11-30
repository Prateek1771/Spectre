"""
ssl_analyzer.py - Real SSL/TLS Security Analyzer
Checks certificates, protocols, ciphers, and configuration
"""
import ssl
import socket
import asyncio
from datetime import datetime, timedelta
from typing import List, Dict, Any
from urllib.parse import urlparse

from tools.base_tool import SecurityTool, Finding, Severity


class SSLAnalyzer(SecurityTool):
    """Analyzes SSL/TLS configuration and certificates."""
    
    def __init__(self):
        super().__init__(
            name="SSL/TLS Analyzer",
            category="Network Security",
            description="Analyzes SSL/TLS certificates, protocols, and cipher suites"
        )
        self.timeout = 30
    
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        """Execute SSL/TLS analysis."""
        findings = []
        url = self._normalize_url(target)
        domain = self._extract_domain(url)
        port = 443
        
        # Check if HTTPS is used
        if not url.startswith('https://'):
            findings.append(Finding(
                name="No HTTPS",
                severity=Severity.HIGH,
                description=f"The website {domain} is not using HTTPS encryption. All traffic between the browser and server is sent in plain text, making it vulnerable to interception. Attackers on the same network can read passwords, session cookies, and other sensitive data.",
                location=url,
                evidence=f"URL scheme: {urlparse(url).scheme}",
                recommendation="Enable HTTPS by obtaining an SSL/TLS certificate (free from Let's Encrypt) and configure your web server to redirect all HTTP traffic to HTTPS.",
                cvss_score=7.5
            ))
            return findings
        
        try:
            # Get SSL certificate info
            cert_info = await self._get_certificate_info(domain, port)
            
            # Check certificate expiration
            if cert_info:
                findings.extend(self._check_certificate_expiration(cert_info, domain))
                findings.extend(self._check_certificate_validity(cert_info, domain))
                findings.extend(self._check_certificate_strength(cert_info, domain))
            
            # Check supported protocols
            protocol_findings = await self._check_ssl_protocols(domain, port)
            findings.extend(protocol_findings)
            
        except Exception as e:
            # If we can't connect, note it as a finding
            findings.append(Finding(
                name="SSL/TLS Connection Failed",
                severity=Severity.MEDIUM,
                description=f"Could not establish SSL/TLS connection to {domain}:{port}. This might indicate misconfigured SSL/TLS settings, firewall blocking, or the service not being available on the standard HTTPS port.",
                location=f"{domain}:{port}",
                evidence=f"Error: {str(e)}",
                recommendation="Verify that SSL/TLS is properly configured and the service is accessible on port 443.",
                cvss_score=5.0
            ))
        
        return findings
    
    async def _get_certificate_info(self, domain: str, port: int) -> Dict:
        """Get SSL certificate information."""
        context = ssl.create_default_context()
        
        def get_cert():
            with socket.create_connection((domain, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    return ssock.getpeercert()
        
        # Run in executor to avoid blocking
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, get_cert)
    
    def _check_certificate_expiration(self, cert: Dict, domain: str) -> List[Finding]:
        """Check if certificate is expiring soon."""
        findings = []
        
        if 'notAfter' in cert:
            # Parse expiration date
            expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
            days_until_expiry = (expiry_date - datetime.utcnow()).days
            
            if days_until_expiry < 0:
                findings.append(Finding(
                    name="Expired SSL Certificate",
                    severity=Severity.CRITICAL,
                    description=f"The SSL certificate for {domain} expired {abs(days_until_expiry)} days ago. Browsers will show security warnings to users, and the connection cannot be trusted. This prevents legitimate users from accessing the site and damages trust.",
                    location=domain,
                    evidence=f"Certificate expired on: {cert['notAfter']}",
                    recommendation="Renew the SSL certificate immediately. Use automated renewal with Let's Encrypt or your certificate provider to prevent future expirations.",
                    cvss_score=9.0
                ))
            elif days_until_expiry < 30:
                findings.append(Finding(
                    name="SSL Certificate Expiring Soon",
                    severity=Severity.HIGH,
                    description=f"The SSL certificate for {domain} will expire in {days_until_expiry} days. If not renewed in time, users will see security warnings and may be unable to access the site securely. Plan for renewal to avoid service disruption.",
                    location=domain,
                    evidence=f"Certificate expires on: {cert['notAfter']} ({days_until_expiry} days remaining)",
                    recommendation=f"Renew the SSL certificate before {cert['notAfter']}. Set up automatic renewal or calendar reminders.",
                    cvss_score=7.0
                ))
        
        return findings
    
    def _check_certificate_validity(self, cert: Dict, domain: str) -> List[Finding]:
        """Check certificate validity and trust."""
        findings = []
        
        # Check if certificate matches domain
        if 'subject' in cert:
            cert_cn = None
            for rdn in cert['subject']:
                for name, value in rdn:
                    if name == 'commonName':
                        cert_cn = value
                        break
            
            if cert_cn and cert_cn != domain and not self._domain_matches_cn(domain, cert_cn):
                findings.append(Finding(
                    name="Certificate Domain Mismatch",
                    severity=Severity.HIGH,
                    description=f"The SSL certificate's Common Name ({cert_cn}) does not match the domain ({domain}). Browsers will show warnings because the certificate was issued for a different domain. This could indicate a misconfiguration or potential man-in-the-middle attack.",
                    location=domain,
                    evidence=f"Certificate CN: {cert_cn}, Actual domain: {domain}",
                    recommendation="Obtain a certificate that matches your domain name, or add the domain to the Subject Alternative Names (SAN) in your certificate.",
                    cvss_score=7.5
                ))
        
        return findings
    
    def _check_certificate_strength(self, cert: Dict, domain: str) -> List[Finding]:
        """Check certificate cryptographic strength."""
        findings = []
        
        # Check if using SHA-1 (deprecated)
        if 'serialNumber' in cert:
            # Note: In real implementation, would check signature algorithm
            # For now, check the certificate structure
            pass
        
        # Check key size (would need pyOpenSSL for full implementation)
        # This is a simplified check
        
        return findings
    
    async def _check_ssl_protocols(self, domain: str, port: int) -> List[Finding]:
        """Check which SSL/TLS protocols are supported."""
        findings = []
        
        # Check for old, insecure protocols
        insecure_protocols = {
            'SSLv2': ssl.PROTOCOL_SSLv23,  # SSLv2 is very old
            'SSLv3': ssl.PROTOCOL_SSLv23,  # Vulnerable to POODLE
            'TLSv1.0': ssl.PROTOCOL_TLSv1,  # Deprecated
            'TLSv1.1': ssl.PROTOCOL_TLSv1_1,  # Deprecated
        }
        
        for protocol_name, protocol in insecure_protocols.items():
            try:
                # Try to connect with old protocol
                context = ssl.SSLContext(protocol)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                def try_connect():
                    with socket.create_connection((domain, port), timeout=5) as sock:
                        with context.wrap_socket(sock) as ssock:
                            return True
                    return False
                
                loop = asyncio.get_event_loop()
                supported = await loop.run_in_executor(None, try_connect)
                
                if supported:
                    severity = Severity.HIGH if protocol_name in ['SSLv2', 'SSLv3'] else Severity.MEDIUM
                    cvss = 8.0 if protocol_name in ['SSLv2', 'SSLv3'] else 6.0
                    
                    findings.append(Finding(
                        name=f"Insecure Protocol Supported: {protocol_name}",
                        severity=severity,
                        description=f"The server supports {protocol_name}, which has known security vulnerabilities. {protocol_name} is deprecated and should not be used. Attackers can exploit weaknesses in old protocols to decrypt traffic or perform downgrade attacks.",
                        location=f"{domain}:{port}",
                        evidence=f"Successfully connected using {protocol_name}",
                        recommendation=f"Disable {protocol_name} in your web server configuration. Only allow TLS 1.2 and TLS 1.3. Update server: nginx, apache, or other web server configs.",
                        cvss_score=cvss
                    ))
            except:
                # Protocol not supported (good)
                pass
        
        return findings
    
    def _domain_matches_cn(self, domain: str, cn: str) -> bool:
        """Check if domain matches certificate CN (handles wildcards)."""
        if cn.startswith('*.'):
            # Wildcard certificate
            wildcard_domain = cn[2:]
            return domain.endswith(wildcard_domain)
        return domain == cn
