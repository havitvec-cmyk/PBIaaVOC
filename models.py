"""
Normalized vulnerability finding model.
All connectors map their native schema to this common structure.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Finding:
    # Identity
    id: str
    source: str                      # "checkmarx" | "qualys"
    scanner_type: str                # "SAST" | "DAST" | "SCA"

    # Classification
    vulnerability_name: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    severity: str                    # Critical / High / Medium / Low / Info
    severity_score: Optional[float]  # CVSS or scanner-native score

    # Location
    project_name: str
    application_name: Optional[str]
    file_path: Optional[str]         # SAST: file path; DAST: URL
    line_number: Optional[int]
    language: Optional[str]

    # Status
    state: str                       # New / Confirmed / False Positive / Fixed / Ignored
    first_detected: Optional[datetime]
    last_detected: Optional[datetime]
    sla_deadline: Optional[datetime]
    sla_breached: bool = False

    # Metadata
    description: Optional[str] = None
    remediation: Optional[str] = None
    raw: dict = field(default_factory=dict)  # original payload for debugging

    def to_flat_dict(self) -> dict:
        """Returns a flat dictionary suitable for CSV / PowerBI export."""
        return {
            "id": self.id,
            "source": self.source,
            "scanner_type": self.scanner_type,
            "vulnerability_name": self.vulnerability_name,
            "cwe_id": self.cwe_id or "",
            "owasp_category": self.owasp_category or "",
            "severity": self.severity,
            "severity_score": self.severity_score or "",
            "project_name": self.project_name,
            "application_name": self.application_name or "",
            "file_path": self.file_path or "",
            "line_number": self.line_number or "",
            "language": self.language or "",
            "state": self.state,
            "first_detected": self.first_detected.isoformat() if self.first_detected else "",
            "last_detected": self.last_detected.isoformat() if self.last_detected else "",
            "sla_deadline": self.sla_deadline.isoformat() if self.sla_deadline else "",
            "sla_breached": self.sla_breached,
            "description": self.description or "",
            "remediation": self.remediation or "",
        }
