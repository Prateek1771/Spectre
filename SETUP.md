# 🚀 Setup & Installation Guide

## Complete step-by-step instructions to get the Security Scanner Platform running

---

## 📋 Prerequisites

### System Requirements
- **Operating System**: Windows, macOS, or Linux
- **Python**: Version 3.10 or higher
- **RAM**: Minimum 2GB (4GB recommended)
- **Disk Space**: 500MB for dependencies
- **Network**: Internet connection for scanning

### Check Python Version
```bash
python --version
# Should show Python 3.10.x or higher

# If python3 is your command:
python3 --version
```

---

## 📦 Installation

### Step 1: Download the Project
```bash
# If using Git:
git clone <repository-url>
cd project_hacker3.0

# OR extract from ZIP:
# Extract project_hacker3.0.zip
# Open terminal/command prompt in extracted folder
```

### Step 2: Create Virtual Environment (Recommended)
```bash
# Create virtual environment
python -m venv venv

# Activate it:
# On Windows:
venv\Scripts\activate

# On macOS/Linux:
source venv/bin/activate

# You should see (venv) in your terminal prompt
```

### Step 3: Install Dependencies
```bash
# Install all required packages
pip install -r requirements.txt

# This will install:
# - google-generativeai (for AI analysis)
# - aiohttp (for async HTTP requests)
# - beautifulsoup4 (for HTML parsing)
# - cryptography (for SSL analysis)
# - dnspython (for DNS checks)
# - and more...
```

---

## 🔑 Google Gemini API Key Setup (Optional but Recommended)

### Why You Need It
The API key enables AI-powered analysis and recommendations. Without it, you'll still get scan results but not the AI-generated insights.

### Get FREE API Key

1. **Visit Google AI Studio**
   - Go to: https://makersuite.google.com/
   - OR: https://aistudio.google.com/

2. **Sign in with Google Account**
   - Use any Google/Gmail account
   - No credit card required!

3. **Create API Key**
   - Click "Get API Key" button
   - Click "Create API Key in new project"
   - Copy the key (starts with `AIza...`)

4. **Configure Environment Variables**
   ```bash
   # Create .env file from example
   cp .env.example .env

   # Edit .env file and add your key:
   # Windows: notepad .env
   # macOS/Linux: nano .env

   # Add this line:
   GOOGLE_API_KEY=AIza_your_actual_key_here
   ```

5. **Save and Close**
   - Save the .env file
   - Keep your API key secret!

### Free Tier Limits
- **60 requests per minute**
- **1,500 requests per day**
- Perfect for this scanner!

---

## ✅ Verify Installation

### Test Basic Functionality
```bash
# Run the scanner
python main.py

# You should see:
# ╔══════════════════════════════════════════════╗
# ║    🛡️  SECURITY SCANNER PLATFORM            ║
# ╚══════════════════════════════════════════════╝
#
# 🚀 Initializing Security Scanner...
# ✅ Initialized 14 security tools
```

### Test a Quick Scan
```bash
# In the menu, select: 1 (Comprehensive Scan)
# Enter URL: https://example.com
# Wait for results...
```

If you see scan results, congratulations! Everything is working.

---

## 🛠️ Troubleshooting

### Issue: "ModuleNotFoundError: No module named 'xxx'"

**Solution:**
```bash
# Make sure virtual environment is activated
# Then reinstall dependencies:
pip install -r requirements.txt

# If still failing, try upgrading pip first:
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Issue: "GOOGLE_API_KEY not found"

**Solution:**
```bash
# This warning is OK if you don't want AI features
# To fix:
# 1. Get API key from https://makersuite.google.com/
# 2. Create .env file:
cp .env.example .env
# 3. Edit .env and add your key
```

### Issue: "SSL: CERTIFICATE_VERIFY_FAILED"

**Solution:**
```bash
# Update certificates:
pip install --upgrade certifi

# On macOS, you might need:
/Applications/Python\ 3.10/Install\ Certificates.command

# Or temporarily bypass (not recommended for production):
# export PYTHONHTTPSVERIFY=0
```

### Issue: "dnspython" installation fails

**Solution:**
```bash
# dnspython is optional
# Scanner works without it, just DNS checks will be limited
# To install separately:
pip install dnspython
```

### Issue: Port scanner not working

**Cause:**
- Port scanning requires elevated privileges on some systems
- Some networks block port scanning

**Solution:**
```bash
# On Linux/macOS:
sudo python main.py

# OR: Scanner will continue without port scan results
# Other 13 tools will still work
```

### Issue: Scans are very slow

**Possible Causes:**
- Network latency
- Firewall blocking connections
- Target website slow to respond

**Solutions:**
- Try scanning a faster website first (like https://example.com)
- Check your internet connection
- Some tools may timeout (this is normal for unreachable services)

---

## 🔧 Advanced Configuration

### Customize Timeouts

Edit tool files to adjust timeouts:

```python
# In tools/ssl_analyzer.py (or any tool)
self.timeout = 30  # Change from 20 to 30 seconds
```

### Disable Specific Tools

Edit `tools/final_tools_and_orchestrator.py`:

```python
# Comment out tools you don't want:
self.tools = [
    SSLAnalyzer(),
    SecurityHeadersAnalyzer(),
    # PortScanner(),  # Disabled
    DNSAnalyzer(),
    # ... rest of tools
]
```

### Configure Report Directory

Edit `main.py`:

```python
# Change report save location:
reports_dir = Path("my_custom_reports")
```

---

## 🐍 Python Version Issues

### Using Different Python Versions

```bash
# If you have multiple Python versions:

# Use python3 explicitly:
python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt
python3 main.py

# OR use py launcher on Windows:
py -3.10 -m venv venv
venv\Scripts\activate
py -3.10 -m pip install -r requirements.txt
py -3.10 main.py
```

### Upgrading Python

If you have Python < 3.10:

**Windows:**
1. Download from https://python.org/downloads/
2. Install Python 3.10+
3. Check "Add to PATH" during installation

**macOS:**
```bash
# Using Homebrew:
brew install python@3.10
```

**Linux:**
```bash
# Ubuntu/Debian:
sudo apt update
sudo apt install python3.10 python3.10-venv

# Fedora:
sudo dnf install python3.10
```

---

## 📁 Project Structure

```
project_hacker3.0/
├── main.py                 # Main CLI application
├── requirements.txt        # Python dependencies
├── .env.example           # Environment variables template
├── README.md              # Project documentation
├── SETUP.md               # This file
├── TOOLS.md               # Tool documentation
├── tools/                 # Security scanning tools
│   ├── ssl_analyzer.py
│   ├── security_headers.py
│   ├── advanced_tools.py
│   └── ...
├── utils/                 # Utility modules
│   ├── report_generator.py
│   └── html_report_generator.py
└── reports/               # Generated reports (created automatically)
```

---

## 🚀 Running the Scanner

### Basic Usage
```bash
# Activate virtual environment (if using)
source venv/bin/activate  # Linux/macOS
venv\Scripts\activate     # Windows

# Run scanner
python main.py

# Follow on-screen menu
```

### Command Line Options

```bash
# Direct scan (coming soon):
python main.py --scan https://example.com

# Quick mode without AI (coming soon):
python main.py --quick https://example.com
```

---

## 🔄 Updating

### Update Dependencies
```bash
# Pull latest changes (if using Git)
git pull

# Update packages
pip install --upgrade -r requirements.txt
```

### Check for Updates
```bash
# Check if packages need updates
pip list --outdated
```

---

## 💾 Uninstallation

```bash
# Deactivate virtual environment
deactivate

# Remove virtual environment
rm -rf venv  # Linux/macOS
rmdir /s venv  # Windows

# Remove project folder
cd ..
rm -rf project_hacker3.0
```

---

## 📞 Getting Help

### Still Having Issues?

1. **Check error messages carefully** - They usually indicate the problem
2. **Read the error logs** - Full tracebacks are shown
3. **Try the example scan** - Test with `https://example.com` first
4. **Check your Python version** - Must be 3.10+
5. **Verify internet connection** - Required for scanning
6. **Review firewall settings** - May block connections

### Common Commands Reference

```bash
# Check Python version
python --version

# Check installed packages
pip list

# Check if package is installed
pip show google-generativeai

# Reinstall specific package
pip install --force-reinstall google-generativeai

# Clear pip cache
pip cache purge
```

---

## ✅ Installation Checklist

- [ ] Python 3.10+ installed
- [ ] Project downloaded/extracted
- [ ] Virtual environment created (optional but recommended)
- [ ] Dependencies installed (`pip install -r requirements.txt`)
- [ ] Google API key obtained (optional)
- [ ] .env file configured (optional)
- [ ] Test scan completed successfully
- [ ] Reports generating correctly

---

**Ready to scan! Return to README.md for usage guide.**

Need tool-specific information? See TOOLS.md
