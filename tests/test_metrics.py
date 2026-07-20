from src.evaluate import compute_metrics


def test_perfect_prediction():
    y = [0, 0, 1, 1]
    m = compute_metrics(y, [0, 0, 1, 1], [0.1, 0.2, 0.9, 0.95])
    assert m["precision"] == 1.0 and m["recall"] == 1.0 and m["f1"] == 1.0
    assert m["false_positive_rate"] == 0.0 and m["roc_auc"] == 1.0


def test_false_positive_rate_and_confusion():
    y      = [0, 0, 0, 1]
    y_pred = [1, 0, 0, 1]            # one false positive, one true positive
    m = compute_metrics(y, y_pred, [0.9, 0.1, 0.2, 0.8])
    assert m["confusion"] == {"tn": 2, "fp": 1, "fn": 0, "tp": 1}
    assert round(m["false_positive_rate"], 3) == 0.333
    assert m["recall"] == 1.0
