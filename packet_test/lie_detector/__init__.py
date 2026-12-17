"""lie-detector: a green check is guilty until it proves itself innocent.

Feed it a green check and it plays prosecutor: it replays the run from
the receipt and publishes a lie report -- the files the verdict never
touched, the config that silently changed since the receipt was issued,
the tests that passed because they never ran.

A verdict you can't re-derive is a rumor.
"""

__version__ = "0.3.0"
