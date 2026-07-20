from src.evaluate import run


def test_harness_runs_all_models():
    out = run(save=False)
    assert set(out["results"]) == {"IsolationForest", "LocalOutlierFactor", "OneClassSVM", "RuleBaseline"}
    assert out["dataset"]["attack_windows"] > 0
    for m in out["results"].values():
        assert 0.0 <= m["precision"] <= 1.0 and 0.0 <= m["recall"] <= 1.0
    # deterministic (seeded): LOF separates this simulation cleanly
    assert out["results"]["LocalOutlierFactor"]["recall"] == 1.0
