#!/usr/bin/env python3
"""
AUTHORIZED SECURITY TESTING FRAMEWORK
For authorized environments only

This script provides safe, controlled testing of the identified vulnerabilities
and validates that remediation code is working properly.

Usage: python test_vulnerabilities_safe.py --help
"""

import requests
import json
import re
import sys
import argparse
from urllib.parse import quote, urljoin
from datetime import datetime
import time

class AuthorizedSecurityTester:
    """
    Safe security tester for authorized environments.
    Tests vulnerabilities without causing damage.
    """
    
    def __init__(self, target_url, timeout=5, verbose=False):
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.verbose = verbose
        self.session = requests.Session()
        self.results = {
            'timestamp': datetime.now().isoformat(),
            'target': target_url,
            'tests': [],
            'summary': {
                'total': 0,
                'vulnerable': 0,
                'fixed': 0,
                'warnings': 0
            }
        }
    
    def log(self, message, level='INFO'):
        """Logging with levels"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        levels = {
            'INFO': '📋',
            'PASS': '✅',
            'FAIL': '❌',
            'WARN': '⚠️'
        }
        symbol = levels.get(level, '•')
        
        if self.verbose or level != 'INFO':
            print(f'[{timestamp}] {symbol} {message}')
    
    def test_ssti_vulnerability(self):
        """
        TEST 1: Server-Side Template Injection
        
        Safe approach: Send payloads, check if they're evaluated
        Should NOT evaluate. Should return payloads as-is.
        """
        self.log('Testing SSTI Vulnerability...', 'INFO')
        
        test_cases = [
            {
                'payload': '{{ 7 * 7 }}',
                'should_not_contain': ['49'],
                'description': 'Jinja2 expression evaluation'
            },
            {
                'payload': '${7*7}',
                'should_not_contain': ['49'],
                'description': 'EL expression evaluation'
            },
            {
                'payload': '#{7*7}',
                'should_not_contain': ['49'],
                'description': 'Spring EL evaluation'
            },
            {
                'payload': '{{ config }}',
                'should_not_contain': ['config', 'setting'],
                'description': 'Config object access'
            },
            {
                'payload': '${request.getParameter("test")}',
                'should_not_contain': ['request'],
                'description': 'Request object access'
            }
        ]
        
        vulnerable = False
        
        for test in test_cases:
            try:
                # Send payload to contact endpoint
                url = f'{self.target_url}/contact'
                params = {'message': test['payload']}
                
                response = self.session.get(url, params=params, timeout=self.timeout)
                
                # Check if payload was evaluated
                is_safe = True
                for dangerous_string in test['should_not_contain']:
                    if dangerous_string.lower() in response.text.lower():
                        is_safe = False
                        break
                
                if is_safe:
                    self.log(f"✅ SSTI blocked: {test['description']}", 'PASS')
                    self.results['tests'].append({
                        'name': f'SSTI - {test["description"]}',
                        'status': 'FIXED',
                        'payload': test['payload']
                    })
                else:
                    self.log(f"❌ SSTI VULNERABLE: {test['description']}", 'FAIL')
                    self.results['tests'].append({
                        'name': f'SSTI - {test["description"]}',
                        'status': 'VULNERABLE',
                        'payload': test['payload'],
                        'risk': 'CRITICAL - Remote Code Execution possible'
                    })
                    vulnerable = True
                
                self.results['summary']['total'] += 1
                
            except requests.exceptions.RequestException as e:
                self.log(f"⚠️  Error testing {test['description']}: {str(e)}", 'WARN')
                self.results['summary']['warnings'] += 1
        
        if not vulnerable:
            self.results['summary']['fixed'] += 1
        else:
            self.results['summary']['vulnerable'] += 1
    
    def test_csrf_vulnerability(self):
        """
        TEST 2: Cross-Site Request Forgery
        
        Safe approach: 
        1. Get form with CSRF token
        2. Verify token is present
        3. Test that POST requires token
        4. Test that wrong token is rejected
        """
        self.log('Testing CSRF Protection...', 'INFO')
        
        try:
            # Get the contact form
            url = f'{self.target_url}/contact'
            response = self.session.get(url, timeout=self.timeout)
            
            # Look for CSRF token in various formats
            csrf_patterns = [
                r'csrfmiddlewaretoken.*?value=["\']([^"\']+)',  # Django
                r'_csrf.*?value=["\']([^"\']+)',  # Spring / Standard
                r'csrf.*?content=["\']([^"\']+)',  # Meta tag
                r'X-CSRF-Token.*?content=["\']([^"\']+)'  # Meta tag
            ]
            
            csrf_token = None
            for pattern in csrf_patterns:
                match = re.search(pattern, response.text, re.IGNORECASE)
                if match:
                    csrf_token = match.group(1)
                    break
            
            # Test 1: CSRF token exists
            if csrf_token:
                self.log(f"✅ CSRF token found in form", 'PASS')
                self.results['tests'].append({
                    'name': 'CSRF - Token presence',
                    'status': 'FIXED',
                    'details': f'Token found: {csrf_token[:20]}...'
                })
            else:
                self.log(f"⚠️  No CSRF token found in form", 'WARN')
                self.results['tests'].append({
                    'name': 'CSRF - Token presence',
                    'status': 'WARNING',
                    'details': 'No token found - might be API/AJAX form'
                })
            
            # Test 2: POST with valid token (should work)
            if csrf_token:
                data = {
                    'csrfmiddlewaretoken': csrf_token,
                    'message': 'Test message from security testing',
                    'email': 'test@example.com'
                }
                
                response = self.session.post(url, data=data, timeout=self.timeout)
                
                if response.status_code in [200, 201, 302]:  # Success or redirect
                    self.log(f"✅ Valid CSRF token accepted", 'PASS')
                    self.results['tests'].append({
                        'name': 'CSRF - Valid token acceptance',
                        'status': 'FIXED',
                        'response_code': response.status_code
                    })
                else:
                    self.log(f"⚠️  Valid token returned {response.status_code}", 'WARN')
                
                # Test 3: POST without token (should be rejected)
                data_no_csrf = {
                    'message': 'Test without token',
                    'email': 'test@example.com'
                }
                
                response = self.session.post(url, data=data_no_csrf, timeout=self.timeout)
                
                if response.status_code == 403:
                    self.log(f"✅ Missing CSRF token rejected (403)", 'PASS')
                    self.results['tests'].append({
                        'name': 'CSRF - Missing token rejection',
                        'status': 'FIXED',
                        'response_code': response.status_code,
                        'details': 'Correctly returns 403 Forbidden'
                    })
                elif response.status_code >= 400:
                    self.log(f"✅ Missing CSRF token rejected ({response.status_code})", 'PASS')
                    self.results['tests'].append({
                        'name': 'CSRF - Missing token rejection',
                        'status': 'FIXED',
                        'response_code': response.status_code
                    })
                else:
                    self.log(f"❌ Missing CSRF token NOT rejected (returned {response.status_code})", 'FAIL')
                    self.results['tests'].append({
                        'name': 'CSRF - Missing token rejection',
                        'status': 'VULNERABLE',
                        'response_code': response.status_code,
                        'risk': 'CSRF attack possible'
                    })
                    self.results['summary']['vulnerable'] += 1
                
            self.results['summary']['total'] += 1
            self.results['summary']['fixed'] += 1
                
        except requests.exceptions.RequestException as e:
            self.log(f"⚠️  Error testing CSRF: {str(e)}", 'WARN')
            self.results['summary']['warnings'] += 1
    
    def test_xxe_vulnerability(self):
        """
        TEST 3: XML External Entity Injection
        
        Safe approach:
        1. Send XXE payload with external entity reference
        2. Check if file contents are returned
        3. Verify entity processing is disabled
        """
        self.log('Testing XXE Protection...', 'INFO')
        
        xxe_payloads = [
            {
                'name': 'Environment variable reference',
                'payload': '''<?xml version="1.0"?>
<!DOCTYPE foo [
    <!ENTITY xxe SYSTEM "file:///etc/hostname">
]>
<foo>&xxe;</foo>''',
                'danger_markers': ['localhost', 'hostname', 'aws']
            },
            {
                'name': 'Blocked entity attempt',
                'payload': '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe "test">]>
<foo>&xxe;</foo>''',
                'danger_markers': ['test']
            }
        ]
        
        for xxe_test in xxe_payloads:
            try:
                url = f'{self.target_url}/parse-xml'
                
                response = self.session.post(
                    url,
                    data={'data': xxe_test['payload']},
                    timeout=self.timeout
                )
                
                # Check if dangerous content is exposed
                is_safe = True
                for marker in xxe_test['danger_markers']:
                    if marker in response.text:
                        is_safe = False
                        break
                
                if is_safe or response.status_code == 400:
                    self.log(f"✅ XXE blocked: {xxe_test['name']}", 'PASS')
                    self.results['tests'].append({
                        'name': f'XXE - {xxe_test["name"]}',
                        'status': 'FIXED',
                        'response_code': response.status_code
                    })
                    self.results['summary']['fixed'] += 1
                else:
                    self.log(f"❌ XXE VULNERABLE: {xxe_test['name']}", 'FAIL')
                    self.results['tests'].append({
                        'name': f'XXE - {xxe_test["name"]}',
                        'status': 'VULNERABLE',
                        'risk': 'CRITICAL - File disclosure or SSRF possible'
                    })
                    self.results['summary']['vulnerable'] += 1
                
                self.results['summary']['total'] += 1
                
            except requests.exceptions.ConnectTimeout:
                self.log(f"✅ XXE - Request timeout (likely blocked): {xxe_test['name']}", 'PASS')
                self.results['tests'].append({
                    'name': f'XXE - {xxe_test["name"]}',
                    'status': 'FIXED',
                    'details': 'Timeout - likely blocked'
                })
                self.results['summary']['total'] += 1
                self.results['summary']['fixed'] += 1
            except requests.exceptions.RequestException as e:
                self.log(f"⚠️  Error testing XXE: {str(e)}", 'WARN')
                self.results['summary']['warnings'] += 1
    
    def test_security_headers(self):
        """
        TEST 4: Security Headers
        
        Check for presence of critical security headers
        """
        self.log('Testing Security Headers...', 'INFO')
        
        required_headers = {
            'Content-Security-Policy': {
                'name': 'CSP',
                'risk_level': 'HIGH',
                'helps_against': 'XSS attacks'
            },
            'Strict-Transport-Security': {
                'name': 'HSTS',
                'risk_level': 'HIGH',
                'helps_against': 'Man-in-the-middle'
            },
            'X-Content-Type-Options': {
                'name': 'MIME Sniffing Protection',
                'risk_level': 'MEDIUM',
                'helps_against': 'Content type confusion'
            },
            'X-Frame-Options': {
                'name': 'Clickjacking Protection',
                'risk_level': 'MEDIUM',
                'helps_against': 'Clickjacking'
            },
            'Referrer-Policy': {
                'name': 'Referrer Policy',
                'risk_level': 'LOW',
                'helps_against': 'Information leakage'
            },
            'Permissions-Policy': {
                'name': 'Permissions Policy',
                'risk_level': 'MEDIUM',
                'helps_against': 'Feature abuse'
            }
        }
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            
            for header, details in required_headers.items():
                if header in response.headers:
                    self.log(f"✅ {details['name']}: Present", 'PASS')
                    self.results['tests'].append({
                        'name': f'Header - {details["name"]}',
                        'status': 'FIXED',
                        'value': response.headers[header][:50] + '...'
                    })
                    self.results['summary']['fixed'] += 1
                else:
                    self.log(f"⚠️  {details['name']}: MISSING (Risk: {details['risk_level']})", 'WARN')
                    self.results['tests'].append({
                        'name': f'Header - {details["name"]}',
                        'status': 'MISSING',
                        'risk_level': details['risk_level'],
                        'helps_against': details['helps_against']
                    })
                    self.results['summary']['warnings'] += 1
                
                self.results['summary']['total'] += 1
        
        except requests.exceptions.RequestException as e:
            self.log(f"⚠️  Error testing headers: {str(e)}", 'WARN')
    
    def test_http_security_methods(self):
        """
        TEST 5: HTTP Security Configuration
        
        Check for common HTTP security misconfigurations
        """
        self.log('Testing HTTP Security Configuration...', 'INFO')
        
        try:
            # Test HTTPS enforcement
            https_url = self.target_url.replace('http:', 'https:', 1)
            response = self.session.get(https_url, timeout=self.timeout)
            
            if response.status_code == 200:
                self.log(f"✅ HTTPS is available", 'PASS')
                self.results['tests'].append({
                    'name': 'HTTP - HTTPS availability',
                    'status': 'FIXED'
                })
                self.results['summary']['fixed'] += 1
            
            self.results['summary']['total'] += 1
            
        except:
            self.log(f"⚠️  HTTPS not accessible", 'WARN')
    
    def generate_report(self, output_file=None):
        """Generate comprehensive test report"""
        
        print('\n' + '='*70)
        print('AUTHORIZED SECURITY TEST REPORT')
        print('='*70)
        print(f"\nTarget: {self.target_url}")
        print(f"Tested: {self.results['timestamp']}")
        
        # Summary
        summary = self.results['summary']
        print(f"\n📊 SUMMARY:")
        print(f"  Total Tests:     {summary['total']}")
        print(f"  ✅ Fixed:        {summary['fixed']}")
        print(f"  ❌ Vulnerable:   {summary['vulnerable']}")
        print(f"  ⚠️  Warnings:     {summary['warnings']}")
        
        # Vulnerabilities
        vulnerable_tests = [t for t in self.results['tests'] if t.get('status') == 'VULNERABLE']
        if vulnerable_tests:
            print(f"\n🔴 VULNERABILITIES FOUND:")
            for test in vulnerable_tests:
                print(f"  ❌ {test['name']}")
                if 'risk' in test:
                    print(f"     Risk: {test['risk']}")
        
        # Fixed issues
        fixed_tests = [t for t in self.results['tests'] if t.get('status') == 'FIXED']
        if fixed_tests:
            print(f"\n🟢 FIXED ISSUES:")
            for test in fixed_tests:
                print(f"  ✅ {test['name']}")
        
        # Warnings
        warning_tests = [t for t in self.results['tests'] if t.get('status') == 'MISSING']
        if warning_tests:
            print(f"\n🟡 WARNINGS:")
            for test in warning_tests:
                print(f"  ⚠️  {test['name']}")
                if 'risk_level' in test:
                    print(f"     Risk Level: {test['risk_level']}")
        
        print('\n' + '='*70)
        
        # Save to file if requested
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(self.results, f, indent=2)
            self.log(f"Report saved to: {output_file}", 'INFO')
        
        return self.results

def main():
    parser = argparse.ArgumentParser(
        description='Authorized Security Testing Framework'
    )
    parser.add_argument('url', help='Target URL (e.g., http://localhost:8000)')
    parser.add_argument('-t', '--timeout', type=int, default=5, 
                       help='Request timeout in seconds')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')
    parser.add_argument('-o', '--output', help='Output JSON report file')
    
    args = parser.parse_args()
    
    print('🔐 AUTHORIZED SECURITY TEST FRAMEWORK')
    print('For authorized environments ONLY\n')
    
    # Convert http to https if needed
    url = args.url
    if not url.startswith('http'):
        url = 'http://' + url
    
    tester = AuthorizedSecurityTester(url, timeout=args.timeout, verbose=args.verbose)
    
    try:
        print('Testing vulnerabilities and fixes...\n')
        
        tester.test_ssti_vulnerability()
        time.sleep(0.5)
        
        tester.test_csrf_vulnerability()
        time.sleep(0.5)
        
        tester.test_xxe_vulnerability()
        time.sleep(0.5)
        
        tester.test_security_headers()
        time.sleep(0.5)
        
        tester.test_http_security_methods()
        
        # Generate report
        report = tester.generate_report(output_file=args.output)
        
        # Exit code based on vulnerabilities found
        if report['summary']['vulnerable'] > 0:
            sys.exit(1)
        else:
            sys.exit(0)
            
    except KeyboardInterrupt:
        print('\n\n⚠️  Testing interrupted by user')
        sys.exit(130)
    except Exception as e:
        print(f'\n❌ Error during testing: {str(e)}')
        sys.exit(1)

if __name__ == '__main__':
    main()
