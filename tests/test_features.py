import pandas as pd
from src.evaluate import labeled_window_features


def _events():
    # one human IP (2 spread-out attempts) + one bot burst in the same minute
    return pd.DataFrame([
        {"user_id": "u1", "ip_address": "1.1.1.1", "timestamp": "2026-01-01 00:00:10", "success": True,  "source": "human"},
        {"user_id": "u1", "ip_address": "1.1.1.1", "timestamp": "2026-01-01 00:05:10", "success": False, "source": "human"},
        {"user_id": "u2", "ip_address": "9.9.9.9", "timestamp": "2026-01-01 00:00:01", "success": False, "source": "bot"},
        {"user_id": "u3", "ip_address": "9.9.9.9", "timestamp": "2026-01-01 00:00:20", "success": False, "source": "bot"},
        {"user_id": "u4", "ip_address": "9.9.9.9", "timestamp": "2026-01-01 00:00:40", "success": False, "source": "bot"},
    ])


def test_window_features_and_label():
    feat = labeled_window_features(_events())
    bot = feat[feat["ip_address"] == "9.9.9.9"].iloc[0]
    assert bot["attempts"] == 3
    assert bot["failure_rate"] == 1.0
    assert bot["unique_users"] == 3
    assert bot["label"] == 1                     # majority-bot window
    human = feat[feat["ip_address"] == "1.1.1.1"]
    assert set(human["label"]) == {0}            # human windows labelled normal
