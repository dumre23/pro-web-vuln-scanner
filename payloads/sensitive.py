# payloads/sensitive.py
"""
Sensitive files commonly exposed by mistake.
Used for direct GET probing (no payload data).
"""

sensitive_file_paths = [
    "/.env",
    "/.git/config",
    "/.svn/entries",
    "/.hg/branch",
    "/.htpasswd",
    "/.htaccess",
    "/config.php",
    "/wp-config.php",
    "/web.config",
    "/server-status",
    "/backup.sql",
    "/db.sql",
    "/dump.sql",
    "/config.yaml",
    "/config.yml",
    "/settings.py",
    "/local.settings.json",
    "/docker-compose.yml",
    "/Dockerfile",
    "/.DS_Store",
    "/.idea/workspace.xml",
    "/.vscode/settings.json",
    "/package-lock.json",
    "/yarn.lock",
]
