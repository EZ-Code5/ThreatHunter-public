"""Home Threat Hunter - a local, defensive threat-hunting dashboard for one Windows PC.

The package is deliberately split so that every module can fail or be
unconfigured without taking the rest of the application down:

    hth.config      filesystem paths and settings persistence
    hth.db          SQLite access and schema migrations
    hth.core        findings engine, job runner, reversible actions
    hth.collectors  read-only local checks (Defender, persistence, ...)
    hth.intel       threat-intel providers (later phases)
    hth.web         server-rendered UI
"""

__version__ = "1.30.0"
APP_NAME = "Home Threat Hunter"
