"""ThreatGuard: detection rules, anomaly analytics and malware scanning."""

from .anomaly import AnomalyEngine, AnomalyResult, FEATURE_NAMES, IsolationForestDetector, StatisticalDetector
from .malware import EICAR, Scanner, default_scanner, eicar_bytes
from .models import Detection, EventView, ScanResult, ThreatContext
from .rules import RULES, describe_rules, evaluate

__all__ = [
    "AnomalyEngine",
    "AnomalyResult",
    "Detection",
    "EICAR",
    "EventView",
    "FEATURE_NAMES",
    "IsolationForestDetector",
    "RULES",
    "ScanResult",
    "Scanner",
    "StatisticalDetector",
    "ThreatContext",
    "default_scanner",
    "describe_rules",
    "eicar_bytes",
    "evaluate",
]
