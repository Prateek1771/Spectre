"""
test_scanner.py - Test the 10 Real Security Tools
"""
import asyncio
import sys
sys.path.insert(0, '.')

from tools.final_tools_and_orchestrator import SecurityScanner


async def main():
    """Test the security scanner on multiple websites."""
    
    # Test targets
    test_targets = [
        "https://example.com",
        "https://github.com",
        "http://testphp.vulnweb.com",
        "https://owasp.org/www-project-juice-shop",  # Intentionally vulnerable
    ]
    
    scanner = SecurityScanner()
    
    for target in test_targets:
        print("\n" + "="*80)
        print(f"SCANNING: {target}")
        print("="*80)
        
        result = await scanner.scan(target)
        
        print(f"\n✅ Security Score: {result['statistics']['security_score']}/100")
        print(f"📊 Risk Level: {result['statistics']['risk_level']}")
        print("\n" + "="*80 + "\n")


if __name__ == "__main__":
    asyncio.run(main())
