# vuln_plugins.py

from typing import List
import re

class Plugin:
    def __init__(self, name: str, payloads: List[str], detect_func):
        self.name = name
        self.payloads = payloads
        self.detect = detect_func


def detect_xss(response, payload):
    return payload in response.text


def detect_sqli(response, payload):
    errors = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark after the character string",
        "quoted string not properly terminated",
        "sqlite error",
        "pg_query(): query failed",
    ]
    return any(err in response.text.lower() for err in errors)


def detect_cmd_injection(response, payload):
    indicators = ["uid=", "gid=", "/bin/bash", "/bin/sh"]
    return any(i in response.text for i in indicators)


def detect_ssti(response, payload):
    return "1337" in response.text or "test123" in response.text


def detect_xxe(response, payload):
    return "root:x" in response.text or "DOCTYPE" in response.text


def detect_crlf(response, payload):
    return "injected-header: crlf" in response.text.lower()


def detect_open_redirect(response, payload):
    return payload in response.url or response.status_code in [301, 302, 303, 307]


def detect_path_traversal(response, payload):
    return "root:x:0:" in response.text or "[boot loader]" in response.text


def load_plugins(payloads_by_type):
    return [
        Plugin("XSS", payloads_by_type["xss"], detect_xss),
        Plugin("SQL Injection", payloads_by_type["sqli"], detect_sqli),
        Plugin("Command Injection", payloads_by_type["cmdi"], detect_cmd_injection),
        Plugin("SSTI", payloads_by_type["ssti"], detect_ssti),
        Plugin("XXE", payloads_by_type["xxe"], detect_xxe),
        Plugin("CRLF Injection", payloads_by_type["crlf"], detect_crlf),
        Plugin("Open Redirect", payloads_by_type["redirect"], detect_open_redirect),
        Plugin("Path Traversal", payloads_by_type["traversal"], detect_path_traversal),
    ]
