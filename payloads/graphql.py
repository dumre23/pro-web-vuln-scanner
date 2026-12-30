# payloads/graphql.py
"""
GraphQL probing payloads for enumeration/misconfig/XSS-style reflection.
Safe and read-only style where possible.
"""

graphql_payloads = [
    # Introspection query
    '{"query":"{__schema{types{name fields{name}}}}"}',

    # Simple field fuzzing
    '{"query":"query{__typename}"}',
    '{"query":"query{nonExistingField}"}',

    # Alias & deeply nested to test depth limits
    '{"query":"query{a:__typename b:__typename c:__typename}"}',
    '{"query":"query{__schema{types{name fields{name args{name}}}}}"}',

    # XSS-style reflection in variables (to test sanitization in GQL UIs)
    '{"query":"query test($x:String!){__typename}","variables":{"x":"<img src=x onerror=alert(1)>"} }',
]
