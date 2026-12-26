"""web-header-audit: check security response headers of sites you own."""

from .audit import AuditResult, Finding, audit_headers

__all__ = ["AuditResult", "Finding", "audit_headers"]
__version__ = "0.1.0"
