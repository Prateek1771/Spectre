# 🛡️ **Professional Web Security Scanner Platform**

### *Enterprise-Grade Security • AI-Powered Insights • Real Vulnerability Detection*

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Security_Scanning-14_Tools-orange?style=for-the-badge" />
  <img src="https://img.shields.io/badge/AI-Google_Gemini_1.5_Flash-9cf?style=for-the-badge" />
  <img src="https://img.shields.io/badge/License-Open%20Source-green?style=for-the-badge" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Maintained-Actively-success?style=flat-square" />
  <img src="https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square" />
</p>

---

## 🌐 **Overview**

A modern, production-ready **Web Security Scanner** integrating **14 real cybersecurity testing tools** with **AI-powered analysis** powered by *Google Gemini*.
Perfect for developers, security analysts, and organizations that need **real, accurate, reproducible** security assessments.

---

# 📦 **Features at a Glance**

### 🔍 **14 Real Security Tools**

* SSL/TLS Analyzer
* Security Headers
* Port Scanner
* DNS/Email Security
* Cookie Security
* CSRF & Form Security
* External Resources Audit
* Content Security Policy Analysis
* Technology Fingerprinting
* robots.txt Analysis
* XSS Scanner
* SQL Injection Tester
* Subdomain Enumeration
* WHOIS Intelligence

### 🤖 **AI-Powered Analysis**

* Executive summaries
* Prioritized issues
* Code-based remediation steps
* OWASP Alignment
* Risk scoring & impact analysis

### 📄 **Reporting**

* Interactive HTML reports
* Auto-generated text reports
* Export support
* Scan history tracking

---

# 🏗️ **System Architecture**

```
                          ┌────────────────────────┐
                          │   User / CLI Input     │
                          └────────────┬───────────┘
                                       │
                                       ▼
                      ┌──────────────────────────────────┐
                      │      Async Orchestrator          │
                      │    (Runs 14 tools in parallel)   │
                      └──────────────────┬───────────────┘
                                         │
     ┌────────────────────────────────────┼─────────────────────────────────────┐
     ▼                                    ▼                                     ▼
┌───────────┐                    ┌────────────────┐                   ┌──────────────────┐
│ Network    │                    │ HTML/Content  │                   │ Security Logic   │
│ Tools      │                    │ Tools         │                   │ Engines          │
├───────────┤                    ├────────────────┤                   ├──────────────────┤
│ Port Scan │                    │ Forms/CSRF     │                   │ XSS Scanner      │
│ DNS Scan  │                    │ Cookie Audit   │                   │ SQLi Tester      │
│ WHOIS     │                    │ CSP Analyzer   │                   │ Headers Engine   │
└───────────┘                    └────────────────┘                   └──────────────────┘
                                         │
                                         ▼
                             ┌────────────────────────┐
                             │     Result Parser      │
                             └────────────┬───────────┘
                                          │
                                          ▼
                        ┌───────────────────────────────────────┐
                        │   Gemini AI Analysis Layer            │
                        │   (Summaries, fixes, risk score)      │
                        └─────────────────────┬─────────────────┘
                                              │
                                              ▼
                          ┌─────────────────────────────────┐
                          │   Final Report Generator        │
                          │ (Text + HTML + Export formats)  │
                          └─────────────────────────────────┘
```

---

# ⚡ **Quick Start**

### **Installation**

```bash
git clone https://github.com/yourname/project_hacker3.0
cd project_hacker3.0
pip install -r requirements.txt
cp .env.example .env
# Add your GOOGLE_API_KEY  
python main.py
```

---

# 🕵️ **Example Scan Output**

<details>
<summary><strong>Click to expand sample output</strong></summary>

```
🔍 Starting comprehensive scan of https://example.com
⚡ Running 14 tools...

SSL/TLS Analyzer:      1 finding
Security Headers:      4 findings
Port Scanner:          2 findings
...

📊 SCORE: 68/100 (MODERATE RISK)

Critical: 0
High:     3
Medium:   5
Low:      2
Info:     1
```

**Top Priority Issue:**

```
Missing HSTS Header
Strict-Transport-Security header not configured.
```

</details>

---

# 🎯 **Use Cases**

### 👨‍💻 Developers

* Pre-deployment scans
* Security best practices
* CI/CD integration

### 🛡️ Security Teams

* Vulnerability assessments
* Attack surface mapping
* Prioritized remediation

### 🏢 Organizations

* Vendor security checks
* Compliance reporting
* Executive-level summaries

---

# 🧠 **Severity & Scoring**

### **Severity Levels**

| Level            | Description                     |
| ---------------- | ------------------------------- |
| 🔴 Critical      | Immediate exploitation possible |
| 🟠 High          | Serious security issue          |
| 🟡 Medium        | Needs attention                 |
| 🟢 Low           | Minor exposure                  |
| 🔵 Informational | No direct risk                  |

### **Risk Score Formula**

```
Start Score: 100
Critical: -25 each
High:     -15 each
Medium:   -8 each
Low:      -3 each
```

---

# 📘 **Educational Resources**

* **OWASP Top 10** — [https://owasp.org/Top10](https://owasp.org/Top10)
* **Web Security Academy** — [https://portswigger.net/web-security](https://portswigger.net/web-security)
* **CVE Database** — [https://cve.mitre.org](https://cve.mitre.org)
* **NIST Security Framework** — [https://nvd.nist.gov](https://nvd.nist.gov)

---

# 🤝 **Contributing**

We welcome high-quality contributions!

**Ways to help:**

* Add new scanners
* Improve detection accuracy
* Enhance HTML reporting
* Optimize async performance

---

# ⚖️ **Legal & Ethical Use**

✔ Permitted:

* Scanning your own websites
* Client sites *with written permission*
* Research & education

❌ Not permitted:

* Unauthorized scanning
* Malicious exploitation
* Automated mass scanning

> **Always obtain explicit authorization before scanning any system.**

---

# 📄 **License**

Open-source.
Use ethically and responsibly.

---

# 🙏 **Credits**

* **Google Gemini AI**
* **Python Security Ecosystem**
* **OWASP Foundation**
* **Security Research Community**

---
