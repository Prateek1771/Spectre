# 🔧 Security Tools Documentation

## Comprehensive guide to all 14 security scanning tools

---

## 📚 Table of Contents

1. [SSL/TLS Analyzer](#1-ssltls-analyzer)
2. [Security Headers Analyzer](#2-security-headers-analyzer)
3. [Port Scanner](#3-port-scanner)
4. [DNS Security Analyzer](#4-dns-security-analyzer)
5. [Cookie Security Analyzer](#5-cookie-security-analyzer)
6. [Form Security Analyzer](#6-form-security-analyzer)
7. [External Resource Analyzer](#7-external-resource-analyzer)
8. [CSP Analyzer](#8-csp-analyzer)
9. [Technology Detector](#9-technology-detector)
10. [Robots.txt Analyzer](#10-robotstxt-analyzer)
11. [XSS Scanner](#11-xss-scanner)
12. [SQL Injection Scanner](#12-sql-injection-scanner)
13. [Subdomain Enumerator](#13-subdomain-enumerator)
14. [WHOIS Analyzer](#14-whois-analyzer)

---

## 1. SSL/TLS Analyzer

### Purpose
Validates SSL/TLS certificates and encryption configuration to ensure secure HTTPS connections.

### What It Checks
- **Certificate Validity**: Not expired, not self-signed
- **Certificate Trust Chain**: Proper CA signing
- **Domain Matching**: Certificate matches requested domain
- **Protocol Versions**: No outdated SSL/TLS versions
- **Cipher Strength**: Strong encryption algorithms in use

### Common Findings

#### 🔴 Expired SSL Certificate
**Description**: SSL certificate has passed its expiration date.
**Impact**: Browsers show security warnings, users cannot access site securely.
**Fix**: Renew certificate immediately through your certificate provider or use Let's Encrypt.

#### 🔴 Self-Signed Certificate
**Description**: Certificate not issued by trusted Certificate Authority.
**Impact**: Browsers show "Not Secure" warnings, users likely to abandon site.
**Fix**: Obtain certificate from trusted CA like Let's Encrypt (free) or commercial providers.

#### 🟠 Weak SSL/TLS Protocol
**Description**: Server supports outdated SSLv2, SSLv3, or TLS 1.0/1.1.
**Impact**: Vulnerable to POODLE, BEAST, and other attacks.
**Fix**: Configure server to use only TLS 1.2 and TLS 1.3.

### Code Examples

**Apache (disable old protocols):**
```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite HIGH:!aNULL:!MD5
```

**Nginx (disable old protocols):**
```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers HIGH:!aNULL:!MD5;
```

**Node.js/Express:**
```javascript
const https = require('https');
const options = {
  minVersion: 'TLSv1.2',
  ciphers: 'HIGH:!aNULL:!MD5'
};
https.createServer(options, app).listen(443);
```

---

## 2. Security Headers Analyzer

### Purpose
Checks for presence and configuration of HTTP security headers that protect against common attacks.

### What It Checks
- **Strict-Transport-Security (HSTS)**: Force HTTPS usage
- **X-Frame-Options**: Clickjacking protection
- **X-Content-Type-Options**: MIME-sniffing prevention
- **X-XSS-Protection**: Browser XSS filter
- **Content-Security-Policy**: XSS and injection protection
- **Referrer-Policy**: Control referrer information leakage
- **Permissions-Policy**: Control browser features

### Common Findings

#### 🟠 Missing HSTS Header
**Description**: No Strict-Transport-Security header found.
**Impact**: Browsers can be tricked into using HTTP, enabling MITM attacks.
**Fix**: Add HSTS header to all HTTPS responses.

#### 🟠 Missing X-Frame-Options
**Description**: No clickjacking protection header.
**Impact**: Site can be embedded in malicious iframes for clickjacking attacks.
**Fix**: Add X-Frame-Options header.

### Code Examples

**Apache (.htaccess):**
```apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Frame-Options "SAMEORIGIN"
Header always set X-Content-Type-Options "nosniff"
Header always set X-XSS-Protection "1; mode=block"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
```

**Nginx:**
```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

**Express.js (using helmet):**
```javascript
const helmet = require('helmet');
app.use(helmet());

// Or manually:
app.use((req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});
```

**Django:**
```python
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
X_FRAME_OPTIONS = 'SAMEORIGIN'
SECURE_CONTENT_TYPE_NOSNIFF = True
```

---

## 3. Port Scanner

### Purpose
Identifies open network ports that may expose unnecessary services to attackers.

### What It Checks
Common ports including:
- **21** - FTP (File Transfer)
- **22** - SSH (Remote Access)
- **23** - Telnet (Insecure Remote Access)
- **25** - SMTP (Email)
- **80** - HTTP (Web)
- **443** - HTTPS (Secure Web)
- **3306** - MySQL Database
- **3389** - RDP (Remote Desktop)
- **5432** - PostgreSQL Database
- **8080** - Alternative HTTP

### Common Findings

#### 🔴 Database Port Exposed (3306, 5432, 27017)
**Description**: MySQL, PostgreSQL, or MongoDB port accessible from internet.
**Impact**: Direct database access if credentials compromised. Data theft, modification possible.
**Fix**: Configure firewall to block database ports from public internet. Allow only localhost or VPN access.

#### 🔴 Telnet Port Open (23)
**Description**: Insecure remote access protocol enabled.
**Impact**: Credentials transmitted in clear text. Remote code execution possible.
**Fix**: Disable Telnet immediately. Use SSH (port 22) instead.

### Code Examples

**Linux Firewall (iptables):**
```bash
# Block MySQL from internet, allow localhost only
iptables -A INPUT -p tcp --dport 3306 -s 127.0.0.1 -j ACCEPT
iptables -A INPUT -p tcp --dport 3306 -j DROP

# Allow only specific IP for SSH
iptables -A INPUT -p tcp --dport 22 -s YOUR_IP -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j DROP
```

**AWS Security Group:**
```
Inbound Rules:
- HTTP (80): 0.0.0.0/0
- HTTPS (443): 0.0.0.0/0
- MySQL (3306): 10.0.0.0/16 (VPC only)
- SSH (22): YOUR_IP/32
```

---

## 4. DNS Security Analyzer

### Purpose
Checks DNS configuration for email security and proper setup.

### What It Checks
- **SPF Records**: Sender Policy Framework for email
- **DMARC Records**: Email authentication policy
- **DNS Configuration**: Proper domain setup
- **Email Security**: Protection against spoofing

### Common Findings

#### 🟡 Missing SPF Record
**Description**: No SPF (Sender Policy Framework) record in DNS.
**Impact**: Anyone can spoof emails from your domain, enabling phishing attacks.
**Fix**: Add SPF TXT record to DNS.

#### 🟡 Missing DMARC Record
**Description**: No DMARC policy configured.
**Impact**: No enforcement of email authentication, email spoofing easier.
**Fix**: Add DMARC TXT record.

### Code Examples

**DNS TXT Records (add to your DNS provider):**
```
# SPF Record
TXT @ "v=spf1 include:_spf.google.com ~all"

# For Microsoft 365:
TXT @ "v=spf1 include:spf.protection.outlook.com ~all"

# DMARC Record
TXT _dmarc "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com"

# DMARC with strict policy:
TXT _dmarc "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com"
```

---

## 5. Cookie Security Analyzer

### Purpose
Analyzes cookie attributes to prevent cookie theft and session hijacking.

### What It Checks
- **Secure Flag**: Cookie only sent over HTTPS
- **HttpOnly Flag**: Cookie not accessible to JavaScript
- **SameSite Attribute**: CSRF protection
- **Cookie Expiration**: Session vs persistent cookies

### Common Findings

#### 🟠 Cookie Missing Secure Flag
**Description**: Cookie can be transmitted over HTTP.
**Impact**: Network attackers can intercept session cookies via MITM attacks.
**Fix**: Add `Secure` flag to all cookies.

#### 🟠 Cookie Missing HttpOnly Flag
**Description**: JavaScript can access cookie.
**Impact**: XSS attacks can steal session tokens.
**Fix**: Add `HttpOnly` flag to session cookies.

### Code Examples

**Express.js:**
```javascript
// Session cookie with all security flags
app.use(session({
  secret: 'your-secret-key',
  cookie: {
    secure: true,      // HTTPS only
    httpOnly: true,    // No JavaScript access
    sameSite: 'lax',  // CSRF protection
    maxAge: 3600000   // 1 hour
  }
}));

// Manual cookie setting
res.cookie('session', token, {
  secure: true,
  httpOnly: true,
  sameSite: 'strict'
});
```

**PHP:**
```php
// Set secure cookie
setcookie(
    'session_id',
    $sessionId,
    [
        'expires' => time() + 3600,
        'path' => '/',
        'domain' => 'example.com',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Lax'
    ]
);

// In php.ini:
session.cookie_secure = 1
session.cookie_httponly = 1
session.cookie_samesite = "Lax"
```

**Django:**
```python
# settings.py
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
```

---

## 6. Form Security Analyzer

### Purpose
Checks HTML forms for CSRF protection and secure configuration.

### What It Checks
- **CSRF Tokens**: Protection against cross-site request forgery
- **Autocomplete Settings**: Sensitive field protection
- **Form Methods**: POST vs GET for sensitive data
- **Input Validation**: Proper field types

### Common Findings

#### 🟠 Missing CSRF Protection
**Description**: POST form lacks CSRF token.
**Impact**: Attackers can create malicious sites that submit forms on behalf of authenticated users.
**Fix**: Implement CSRF tokens in all forms.

### Code Examples

**Django:**
```html
<form method="post">
  {% csrf_token %}
  <input type="text" name="username">
  <button type="submit">Submit</button>
</form>
```

**Express.js (csurf middleware):**
```javascript
const csrf = require('csurf');
app.use(csrf());

app.get('/form', (req, res) => {
  res.render('form', { csrfToken: req.csrfToken() });
});

// In template:
<form method="post">
  <input type="hidden" name="_csrf" value="<%= csrfToken %>">
  <input type="text" name="data">
  <button type="submit">Submit</button>
</form>
```

**PHP:**
```php
// Generate token
session_start();
$_SESSION['csrf_token'] = bin2hex(random_bytes(32));

// In form:
<form method="post">
  <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
  <input type="text" name="data">
  <button type="submit">Submit</button>
</form>

// Validate on submit:
if ($_POST['csrf_token'] !== $_SESSION['csrf_token']) {
    die('CSRF validation failed');
}
```

---

## 7. External Resource Analyzer

### Purpose
Checks security of externally loaded resources (scripts, stylesheets, images).

### What It Checks
- **HTTP vs HTTPS**: Insecure resource loading
- **Subresource Integrity (SRI)**: CDN resource tampering protection
- **Third-Party Scripts**: Dependency security

### Common Findings

#### 🟠 Insecure External Script (HTTP)
**Description**: JavaScript loaded over HTTP instead of HTTPS.
**Impact**: Scripts can be intercepted and modified (MITM), allowing code injection.
**Fix**: Use HTTPS for all external resources.

#### 🟡 External Script Without SRI
**Description**: CDN script lacks integrity hash.
**Impact**: If CDN compromised, malicious code could be injected.
**Fix**: Add SRI hashes to all external scripts.

### Code Examples

**HTML with SRI:**
```html
<!-- CDN with SRI hash -->
<script
  src="https://cdn.example.com/library.js"
  integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/ux4RBz0lZRt9pFOkL3Rqz0A8Rt1wZYB"
  crossorigin="anonymous">
</script>

<!-- CSS with SRI -->
<link
  rel="stylesheet"
  href="https://cdn.example.com/style.css"
  integrity="sha384-abc123..."
  crossorigin="anonymous">
```

**Generate SRI Hash:**
```bash
# Using openssl:
curl https://cdn.example.com/library.js | openssl dgst -sha384 -binary | openssl base64 -A

# Using srihash.org (online tool)
# Visit: https://www.srihash.org/
```

---

## 8. CSP Analyzer

### Purpose
Analyzes Content Security Policy configuration for XSS protection.

### What It Checks
- **CSP Presence**: Whether CSP header exists
- **unsafe-inline**: Weak inline script allowance
- **unsafe-eval**: Dangerous eval() allowance
- **Wildcard Sources**: Overly permissive policies

### Common Findings

#### 🟠 Missing Content Security Policy
**Description**: No CSP header found.
**Impact**: No protection against XSS attacks. Injected scripts execute freely.
**Fix**: Implement strict CSP header.

#### 🟡 CSP Allows unsafe-inline
**Description**: CSP permits inline scripts.
**Impact**: Weakens XSS protection significantly.
**Fix**: Remove unsafe-inline, use nonces or hashes.

### Code Examples

**Basic CSP (restrictive):**
```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
```

**CSP with CDN (using nonces):**
```html
<!-- Server generates random nonce -->
<meta http-equiv="Content-Security-Policy"
      content="default-src 'self'; script-src 'self' 'nonce-rAnd0m123' https://cdn.example.com; style-src 'self' 'nonce-rAnd0m123'">

<!-- Scripts use the nonce -->
<script nonce="rAnd0m123">
  // Inline script allowed with nonce
</script>
```

**Express.js (using helmet):**
```javascript
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'", "https://cdn.example.com"],
    styleSrc: ["'self'", "'unsafe-inline'"],
    imgSrc: ["'self'", "data:", "https:"],
    connectSrc: ["'self'"],
    fontSrc: ["'self'"],
    objectSrc: ["'none'"],
    frameAncestors: ["'none'"],
    baseUri: ["'self'"],
    formAction: ["'self'"]
  }
}));
```

---

## 9. Technology Detector

### Purpose
Identifies web technologies, frameworks, and CMS platforms in use.

### What It Checks
- **Web Frameworks**: React, Angular, Vue, etc.
- **CMS Platforms**: WordPress, Drupal, Joomla
- **Server Information**: Apache, Nginx, IIS
- **JavaScript Libraries**: jQuery, Bootstrap, etc.

### Common Findings

#### 🔵 Technology Stack Identified
**Description**: Detected frameworks and libraries.
**Impact**: Informational - helps understand attack surface.
**Recommendation**: Keep all detected technologies updated to latest versions.

---

## 10. Robots.txt Analyzer

### Purpose
Analyzes robots.txt file for security implications and information disclosure.

### What It Checks
- **File Existence**: Whether robots.txt exists
- **Sensitive Paths**: Disallowed paths that reveal structure
- **Security.txt**: Security contact information

### Common Findings

#### 🟡 Sensitive Paths in Robots.txt
**Description**: Robots.txt reveals admin, backup, or config paths.
**Impact**: Attackers can discover interesting directories from robots.txt.
**Fix**: Don't rely on robots.txt for security. Use proper access controls.

---

## 11. XSS Scanner

### Purpose
Detects Cross-Site Scripting vulnerabilities in web applications.

### What It Checks
- **Reflected XSS**: URL parameters reflected in response
- **Stored XSS**: Form inputs stored and displayed
- **DOM-based XSS**: Dangerous JavaScript patterns

### Common Findings

#### 🟠 Potential Reflected XSS
**Description**: User input reflected without encoding.
**Impact**: Attackers can inject malicious scripts that steal credentials or session tokens.
**Fix**: Implement context-aware output encoding.

### Code Examples

**Secure Output Encoding:**
```javascript
// React (automatic escaping)
<div>{userInput}</div>

// Vue (automatic escaping)
<div>{{ userInput }}</div>

// Manual escaping
function escapeHtml(text) {
  const map = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  };
  return text.replace(/[&<>"']/g, m => map[m]);
}
```

---

## 12. SQL Injection Scanner

### Purpose
Tests for SQL injection vulnerabilities in web applications.

### What It Checks
- **Error-based SQLi**: SQL errors in responses
- **Blind SQLi**: Response differences indicating SQL manipulation

### Common Findings

#### 🔴 SQL Injection Detected
**Description**: Application vulnerable to SQL injection.
**Impact**: Complete database compromise, data theft, authentication bypass.
**Fix**: Use parameterized queries/prepared statements.

### Code Examples

**Secure Database Queries:**
```javascript
// Node.js with parameterized queries
const userId = req.params.id;

// ❌ VULNERABLE:
db.query(`SELECT * FROM users WHERE id = ${userId}`);

// ✅ SECURE:
db.query('SELECT * FROM users WHERE id = ?', [userId]);
```

```python
# Python with parameterized queries
user_id = request.args.get('id')

# ❌ VULNERABLE:
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

# ✅ SECURE:
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
```

---

## 13. Subdomain Enumerator

### Purpose
Discovers subdomains to map attack surface.

### What It Checks
Common subdomains like:
- www, mail, ftp, admin
- webmail, smtp, pop
- dev, staging, test
- api, mobile, vpn

### Common Findings

#### 🔵 Subdomains Discovered
**Description**: Found additional subdomains.
**Impact**: Each subdomain is potential attack surface.
**Recommendation**: Audit all subdomains for security, disable unused ones.

---

## 14. WHOIS Analyzer

### Purpose
Gathers domain registration information for security intelligence.

### What It Checks
- **Domain Registration**: Owner information
- **Privacy Protection**: Whether whois privacy enabled
- **Expiration Dates**: Domain expiry

### Common Findings

#### 🔵 WHOIS Information Available
**Description**: Domain registration data retrieved.
**Impact**: Informational only.
**Recommendation**: Use domain privacy protection, keep registration updated.

---

## 🎯 Tool Integration

All tools run in parallel for maximum efficiency:
- Average scan time: 20-45 seconds
- Async/await architecture
- Independent tool execution
- Graceful error handling

---

## 📈 Adding Custom Tools

To add your own security tool:

1. **Create tool class** (inherit from SecurityTool):
```python
from tools.base_tool import SecurityTool, Finding, Severity

class MyCustomTool(SecurityTool):
    def __init__(self):
        super().__init__(
            name="My Custom Tool",
            category="Custom Security",
            description="What this tool does"
        )

    async def _execute_scan(self, target, options):
        findings = []
        # Your scan logic here
        return findings
```

2. **Add to scanner** in `final_tools_and_orchestrator.py`:
```python
from tools.my_custom_tool import MyCustomTool

self.tools = [
    # ... existing tools
    MyCustomTool(),
]
```

---

**Return to README.md for main documentation**
**See SETUP.md for installation instructions**
