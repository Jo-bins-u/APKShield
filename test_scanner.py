#!/usr/bin/env python3
"""
Test script for Fake APK Detector
Tests the scanner with sample APK files
"""

import requests
import sys
import json
from pathlib import Path

def test_scanner(apk_path, api_url="http://127.0.0.1:5000"):
    """Test the APK scanner with a given file"""
    
    print("=" * 60)
    print("Fake APK Detector - Test Script")
    print("=" * 60)
    
    # Check if file exists
    if not Path(apk_path).exists():
        print(f"❌ Error: File not found: {apk_path}")
        return False
    
    # Check if file is APK
    if not apk_path.endswith('.apk'):
        print(f"❌ Error: File must be an APK: {apk_path}")
        return False
    
    print(f"\n📱 Testing APK: {Path(apk_path).name}")
    print(f"🔗 API URL: {api_url}/scan")
    
    # Check if server is running
    try:
        health_check = requests.get(f"{api_url}/health", timeout=5)
        if health_check.status_code == 200:
            print("✅ Server is running")
        else:
            print("⚠️  Server responded but may have issues")
    except requests.exceptions.ConnectionError:
        print("❌ Error: Cannot connect to server. Is it running?")
        print(f"   Make sure Flask app is running on {api_url}")
        return False
    except requests.exceptions.Timeout:
        print("❌ Error: Server timeout")
        return False
    
    # Upload and scan APK
    print("\n⏳ Uploading and scanning APK...")
    print("   This may take several minutes...\n")
    
    try:
        with open(apk_path, 'rb') as apk_file:
            files = {'apk': apk_file}
            response = requests.post(
                f"{api_url}/scan",
                files=files,
                timeout=600  # 10 minutes timeout
            )
        
        if response.status_code == 200:
            result = response.json()
            print_results(result)
            return True
        else:
            error_data = response.json()
            print(f"❌ Scan failed: {error_data.get('error', 'Unknown error')}")
            if 'details' in error_data:
                print(f"   Details: {error_data['details']}")
            return False
            
    except requests.exceptions.Timeout:
        print("❌ Error: Scan timeout - APK may be too large or complex")
        return False
    except requests.exceptions.ConnectionError:
        print("❌ Error: Connection lost during scan")
        return False
    except Exception as e:
        print(f"❌ Unexpected error: {str(e)}")
        return False

def print_results(result):
    """Pretty print scan results"""
    
    print("=" * 60)
    print("SCAN RESULTS")
    print("=" * 60)
    
    # Verdict
    verdict = result.get('verdict', 'UNKNOWN')
    risk_score = result.get('risk_score', 0)
    
    verdict_emoji = {
        'SAFE': '✅',
        'POTENTIALLY RISKY': '⚠️',
        'SUSPICIOUS': '🔶',
        'FAKE/MALICIOUS': '❌'
    }
    
    emoji = verdict_emoji.get(verdict, '❓')
    
    print(f"\n{emoji} VERDICT: {verdict}")
    print(f"📊 RISK SCORE: {risk_score}/100")
    print(f"💡 RECOMMENDATION: {result.get('recommendation', 'N/A')}")
    
    # Findings
    findings = result.get('findings', [])
    if findings:
        print(f"\n🔍 SECURITY FINDINGS ({len(findings)}):")
        for i, finding in enumerate(findings, 1):
            print(f"   {i}. {finding}")
    else:
        print("\n✅ No security issues found")
    
    # Details
    details = result.get('details', {})
    if details:
        print("\n📋 APK DETAILS:")
        if details.get('app_name'):
            print(f"   App Name: {details['app_name']}")
        if details.get('package_name'):
            print(f"   Package: {details['package_name']}")
        if details.get('total_permissions') is not None:
            print(f"   Dangerous Permissions: {details['total_permissions']}")
        if details.get('high_risk_permissions') is not None:
            print(f"   High Risk Permissions: {details['high_risk_permissions']}")
    
    # Permissions list
    dangerous_perms = details.get('dangerous_permissions', [])
    if dangerous_perms and len(dangerous_perms) > 0:
        print(f"\n🔐 DANGEROUS PERMISSIONS ({len(dangerous_perms)}):")
        for perm in dangerous_perms[:10]:  # Show first 10
            print(f"   - {perm}")
        if len(dangerous_perms) > 10:
            print(f"   ... and {len(dangerous_perms) - 10} more")
    
    # Metadata
    if result.get('timestamp'):
        print(f"\n⏰ Scan Time: {result['timestamp']}")
    if result.get('filename'):
        print(f"📁 Filename: {result['filename']}")
    
    print("\n" + "=" * 60)
    
    # Export to JSON
    export_path = Path(result.get('filename', 'scan_result') + '_result.json')
    with open(export_path, 'w') as f:
        json.dump(result, f, indent=2)
    print(f"📄 Full results exported to: {export_path}")
    print("=" * 60)

def main():
    """Main function"""
    
    if len(sys.argv) < 2:
        print("Usage: python test_scanner.py <path_to_apk> [api_url]")
        print("\nExample:")
        print("  python test_scanner.py sample.apk")
        print("  python test_scanner.py sample.apk http://localhost:5000")
        sys.exit(1)
    
    apk_path = sys.argv[1]
    api_url = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:5000"
    
    success = test_scanner(apk_path, api_url)
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
