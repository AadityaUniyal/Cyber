"""Rules that need logic beyond a regex. Each registers itself with ``@python_rule``.

Bump ENGINE_VERSION in engine.py whenever behaviour here changes, so the ruleset hash
(and therefore the cache key of every analysis) changes too.
"""
