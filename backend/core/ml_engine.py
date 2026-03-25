from typing import Dict


def heuristic_ml_score(features: Dict) -> float:
    raw = float(features.get("raw_score", 0) or 0)
    # Normalized heuristic-driven score that always returns [0,1].
    return max(0.0, min(raw / 80.0, 1.0))
