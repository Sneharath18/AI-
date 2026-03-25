from backend.core.calibration_benchmark import ScoredSample, evaluate_predictions, sweep_thresholds


def test_evaluate_predictions_metrics_shape():
    samples = [
        ScoredSample(url="a", expected="RISKY", score=0.9),
        ScoredSample(url="b", expected="RISKY", score=0.7),
        ScoredSample(url="c", expected="SAFE", score=0.2),
        ScoredSample(url="d", expected="SAFE", score=0.65),
    ]

    out = evaluate_predictions(samples, risky_threshold=0.6)

    assert out["tp"] == 2
    assert out["fp"] == 1
    assert out["tn"] == 1
    assert out["fn"] == 0
    assert 0 <= out["precision"] <= 1
    assert 0 <= out["recall"] <= 1
    assert 0 <= out["false_positive_rate"] <= 1


def test_sweep_thresholds_returns_best():
    samples = [
        ScoredSample(url="a", expected="RISKY", score=0.8),
        ScoredSample(url="b", expected="RISKY", score=0.75),
        ScoredSample(url="c", expected="SAFE", score=0.2),
        ScoredSample(url="d", expected="SAFE", score=0.4),
    ]

    sweep = sweep_thresholds(samples, start=0.5, end=0.8, step=0.1)
    assert "best" in sweep
    assert "all" in sweep
    assert len(sweep["all"]) >= 3
    assert 0.5 <= sweep["best"]["threshold"] <= 0.8
