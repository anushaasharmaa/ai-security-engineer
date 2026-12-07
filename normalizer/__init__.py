"""Finding normalization: scanner-specific JSON -> one common schema."""
from normalizer.base import (
    NormalizationError,
    ScannerParser,
    available_scanners,
    get_parser,
    normalize,
    register_parser,
)
from normalizer.checkov_parser import CheckovParser
from normalizer.gitleaks_parser import GitleaksParser
from normalizer.schema import FindingStatus, NormalizedFinding, Severity, make_finding_id
from normalizer.semgrep_parser import SemgrepParser
from normalizer.trivy_parser import TrivyParser

register_parser(SemgrepParser())
register_parser(GitleaksParser())
register_parser(TrivyParser())
register_parser(CheckovParser())

__all__ = [
    "CheckovParser", "FindingStatus", "GitleaksParser", "TrivyParser", "NormalizationError", "NormalizedFinding",
    "ScannerParser", "SemgrepParser", "Severity", "available_scanners", "get_parser",
    "make_finding_id", "normalize", "register_parser",
]
