from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import dataclass
from typing import Dict, List

import pandas as pd

from backend.core.ensemble import compute_ensemble
from backend.core.ml_pipeline import ml_pipeline
from backend.core.threat_intel import run_threat_intel
from backend.core.url_analyzer import analyze_url

SAFE = "SAFE"
SUSPICIOUS = "SUSPICIOUS"
RISKY = "RISKY"


@dataclass
class ScoredSample:
    url: str
    expected: str
    score: float


def classify_score(score: float, suspicious_threshold: float = 0.30, risky_threshold: float = 0.60) -> str:
    if score >= risky_threshold:
        return RISKY
    if score >= suspicious_threshold:
        return SUSPICIOUS
    return SAFE


def evaluate_predictions(samples: List[ScoredSample], risky_threshold: float) -> Dict[str, float]:
    tp = fp = tn = fn = 0

    for sample in samples:
        pred_risky = sample.score >= risky_threshold
        exp_risky = sample.expected == RISKY
        if pred_risky and exp_risky:
            tp += 1
        elif pred_risky and not exp_risky:
            fp += 1
        elif not pred_risky and not exp_risky:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / max(1, tp + tn + fp + fn)
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
        "f1": round(f1, 4),
    }


def sweep_thresholds(samples: List[ScoredSample], start: float = 0.50, end: float = 0.85, step: float = 0.02) -> Dict[str, float]:
    current = start
    rows = []
    while current <= end + 1e-9:
        metrics = evaluate_predictions(samples, risky_threshold=round(current, 3))
        rows.append({"threshold": round(current, 3), **metrics})
        current += step

    rows.sort(key=lambda r: (r["f1"], -r["false_positive_rate"], r["recall"]), reverse=True)
    best = rows[0] if rows else {"threshold": 0.6}
    return {"best": best, "all": rows}


def default_samples() -> List[Dict[str, str]]:
    return [
        {"url": "https://www.google.com", "label": SAFE},
        {"url": "https://accounts.google.com", "label": SAFE},
        {"url": "https://www.microsoft.com", "label": SAFE},
        {"url": "https://github.com", "label": SAFE},
        {"url": "https://www.amazon.in", "label": SAFE},
        {"url": "https://www.paypal.com/signin", "label": SAFE},
        {"url": "https://stackoverflow.com", "label": SAFE},
        {"url": "https://www.wikipedia.org", "label": SAFE},
        {"url": "https://apple.com", "label": SAFE},
        {"url": "https://linkedin.com", "label": SAFE},
        {"url": "http://185.199.111.153/login/verify-account", "label": RISKY},
        {"url": "https://paypa1-secure-login.xyz/verify", "label": RISKY},
        {"url": "https://microsoft-account-recovery-click.top/update", "label": RISKY},
        {"url": "https://secure-banking-alert.gq/confirm-password", "label": RISKY},
        {"url": "https://appleid-check-session.win/login.php", "label": RISKY},
        {"url": "http://free-prize-claim-now.click/winner", "label": RISKY},
        {"url": "https://bit.ly/3phishdemo", "label": RISKY},
        {"url": "https://xn--pple-43d.com/secure", "label": RISKY},
        {"url": "https://account-auth-verify-update.loan/session", "label": RISKY},
        {"url": "http://login-confirm-security.tk/validate", "label": RISKY},
    ]


async def score_url(url: str, use_threat_intel: bool = False) -> float:
    features = analyze_url(url)
    threat = {
        "virustotal": {"malicious": 0},
        "phishtank": {"in_database": False, "verified": False},
        "google_safe_browsing": {"threat_found": False},
        "urlhaus": {"status": "clean"},
    }
    if use_threat_intel:
        threat = await run_threat_intel(url)

    fv = ml_pipeline.extract_feature_vector(features, features.get("hyperlink_analysis", {}))
    ml_score, _ = ml_pipeline.predict(fv)
    ml_breakdown = ml_pipeline.predict_component_scores(fv)

    result = compute_ensemble(features, threat, nlp_score=0.0, ml_score=ml_score, ml_breakdown=ml_breakdown)
    return float(result.get("confidence", 0.0))


async def build_scored_samples(raw_samples: List[Dict[str, str]], use_threat_intel: bool = False) -> List[ScoredSample]:
    scored = []
    for row in raw_samples:
        url = str(row["url"]).strip()
        expected = str(row["label"]).strip().upper()
        score = await score_url(url, use_threat_intel=use_threat_intel)
        scored.append(ScoredSample(url=url, expected=expected, score=score))
    return scored


def parse_csv_samples(csv_path: str) -> List[Dict[str, str]]:
    df = pd.read_csv(csv_path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("CSV must include 'url' and 'label' columns")

    out = []
    for _, row in df.iterrows():
        label = str(row["label"]).strip().upper()
        if label not in {SAFE, RISKY}:
            label = RISKY if label in {"1", "PHISHING", "MALICIOUS"} else SAFE
        out.append({"url": str(row["url"]), "label": label})
    return out


async def run_benchmark(csv_path: str = "", use_threat_intel: bool = False):
    raw = parse_csv_samples(csv_path) if csv_path else default_samples()
    scored = await build_scored_samples(raw, use_threat_intel=use_threat_intel)

    baseline_threshold = 0.60
    baseline = evaluate_predictions(scored, risky_threshold=baseline_threshold)
    sweep = sweep_thresholds(scored)

    preview = [
        {
            "url": s.url,
            "expected": s.expected,
            "score": round(s.score, 4),
            "predicted": classify_score(s.score, risky_threshold=baseline_threshold),
        }
        for s in scored
    ]

    report = {
        "samples": len(scored),
        "baseline_threshold": baseline_threshold,
        "baseline": baseline,
        "best_threshold": sweep["best"]["threshold"],
        "best_metrics": {k: v for k, v in sweep["best"].items() if k != "threshold"},
        "top_rows": preview[:12],
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="URL detector calibration benchmark")
    parser.add_argument("--csv", default="", help="Optional CSV with url,label columns (label=SAFE/RISKY)")
    parser.add_argument(
        "--use-threat-intel",
        action="store_true",
        help="Enable live threat-intel lookups during scoring (slower, network dependent)",
    )
    args = parser.parse_args()
    asyncio.run(run_benchmark(csv_path=args.csv, use_threat_intel=args.use_threat_intel))
