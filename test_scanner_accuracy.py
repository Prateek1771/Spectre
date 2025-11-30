"""
test_scanner_accuracy.py - Test Scanner Accuracy
Run this to verify scanners are detecting unique, site-specific issues
"""
import asyncio
from tools.final_tools_and_orchestrator import SecurityScanner


async def test_multiple_sites():
    """Test scanner on multiple different websites to verify unique results."""

    test_sites = [
        "https://example.com",      # Basic static site
        "https://github.com",       # Complex web application
        "http://testphp.vulnweb.com",  # Intentionally vulnerable test site
    ]

    scanner = SecurityScanner()

    print("\n" + "="*80)
    print("SCANNER ACCURACY TEST")
    print("="*80)
    print("\nTesting scanner on 3 different websites to verify unique results...\n")

    results = {}

    for site in test_sites:
        print(f"\n{'='*80}")
        print(f"Scanning: {site}")
        print(f"{'='*80}\n")

        try:
            result = await scanner.scan(site)
            results[site] = result

            # Display summary
            stats = result['statistics']
            print(f"\n📊 Results for {site}:")
            print(f"   Security Score: {stats['security_score']}/100")
            print(f"   Risk Level: {stats['risk_level']}")
            print(f"   Total Findings: {stats['total_findings']}")
            print(f"   Critical: {stats['critical_count']}, High: {stats['high_count']}, Medium: {stats['medium_count']}")

        except Exception as e:
            print(f"\n❌ Error scanning {site}: {e}")
            continue

    # Compare results
    print("\n" + "="*80)
    print("COMPARISON ANALYSIS")
    print("="*80)

    if len(results) >= 2:
        sites = list(results.keys())
        for i, site1 in enumerate(sites):
            for site2 in sites[i+1:]:
                r1 = results[site1]
                r2 = results[site2]

                # Compare finding counts
                diff = abs(r1['statistics']['total_findings'] - r2['statistics']['total_findings'])

                print(f"\n{site1} vs {site2}:")
                print(f"  Finding count difference: {diff}")
                print(f"  {site1}: {r1['statistics']['total_findings']} findings")
                print(f"  {site2}: {r2['statistics']['total_findings']} findings")

                # Check for unique findings
                findings1 = {f.name for f in r1['all_findings']}
                findings2 = {f.name for f in r2['all_findings']}

                unique1 = findings1 - findings2
                unique2 = findings2 - findings1

                if unique1:
                    print(f"  Unique to {site1}: {len(unique1)} findings")
                if unique2:
                    print(f"  Unique to {site2}: {len(unique2)} findings")

    # Final verdict
    print("\n" + "="*80)
    print("VERDICT")
    print("="*80)

    total_findings = [r['statistics']['total_findings'] for r in results.values()]

    if len(set(total_findings)) == len(total_findings):
        print("\n✅ PASS: Each website has a unique number of findings")
        print("   This indicates the scanner is detecting site-specific issues.")
    elif max(total_findings) - min(total_findings) > 3:
        print("\n✅ PASS: Significant variation in findings between sites")
        print("   Scanner is detecting different security postures.")
    else:
        print("\n⚠️  WARNING: Similar finding counts across different sites")
        print("   Scanner may need further calibration.")

    print(f"\nFinding range: {min(total_findings)} to {max(total_findings)} findings")
    print("\n" + "="*80)


async def test_specific_tool():
    """Test a specific tool to see what it detects."""
    from tools.improved_scanners import ImprovedXSSScanner, ImprovedSQLInjectionScanner
    from tools.security_headers import SecurityHeadersAnalyzer

    print("\n" + "="*80)
    print("SPECIFIC TOOL TEST")
    print("="*80)

    # Test XSS Scanner
    print("\n📝 Testing XSS Scanner on intentionally vulnerable site...")
    xss_scanner = ImprovedXSSScanner()
    result = await xss_scanner.scan("http://testphp.vulnweb.com/artists.php?artist=1")

    if result.findings:
        print(f"✅ XSS Scanner detected {len(result.findings)} potential issues")
        for finding in result.findings[:2]:
            print(f"   - {finding.name}: {finding.severity.value}")
    else:
        print("ℹ️  No XSS vulnerabilities detected")

    # Test Security Headers
    print("\n📝 Testing Security Headers Analyzer on GitHub...")
    headers_scanner = SecurityHeadersAnalyzer()
    result = await headers_scanner.scan("https://github.com")

    if result.findings:
        print(f"✅ Headers Scanner detected {len(result.findings)} issues")
        for finding in result.findings[:3]:
            print(f"   - {finding.name}: {finding.severity.value}")
    else:
        print("✅ All security headers properly configured")

    print("\n" + "="*80)


if __name__ == "__main__":
    print("\n🔬 Security Scanner Accuracy Test Suite\n")
    print("This will test the scanner on multiple websites to verify:")
    print("1. Each site gets unique, specific results")
    print("2. Scanners detect actual vulnerabilities")
    print("3. Results vary based on site security posture\n")

    choice = input("Run full test (f) or specific tool test (s)? [f/s]: ").strip().lower()

    if choice == 's':
        asyncio.run(test_specific_tool())
    else:
        asyncio.run(test_multiple_sites())
