"""Evaluation + model benchmark for the credential-stuffing detector.

Why this file exists: the detector is unsupervised, but our traffic has ground
truth (each event is human or bot). This harness uses those labels to measure
detection quality honestly:

  * data is a labeled simulation of human IPs + several bot IPs of varying
    intensity (so the task isn't trivially separable);
  * features are the same per-IP / per-minute windows the product uses;
  * models are fit on NORMAL (human) windows only and evaluated on a held-out
    mix -- the correct protocol for anomaly detection, and it avoids training
    and testing on the same rows the way the original pipeline did;
  * we report precision / recall / F1 / false-positive-rate at the model's own
    threshold, plus ROC-AUC and PR-AUC over the continuous anomaly score.

Run:
    python -m src.evaluate            # headline metrics + model benchmark
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    roc_auc_score, average_precision_score, confusion_matrix,
)

FEATURES = ["attempts", "failure_rate", "unique_users", "burst_ratio"]
SEED = 42
ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Labeled data
# --------------------------------------------------------------------------- #
def simulate_labeled(seed: int = SEED, n_users: int = 120, n_attack_ips: int = 8) -> pd.DataFrame:
    """Human logins + several bot IPs of varying intensity, each event labeled."""
    rng = random.Random(seed)
    base = datetime(2026, 1, 1)
    rows = []

    # Normal human traffic: a few attempts, spread out, mostly successful.
    for u in range(n_users):
        ip = f"192.168.{rng.randint(0, 9)}.{rng.randint(1, 250)}"
        for _ in range(rng.randint(2, 6)):
            rows.append({
                "user_id": f"user_{u}",
                "ip_address": ip,
                "timestamp": base + timedelta(minutes=rng.randint(1, 4000)),
                "success": rng.random() > 0.2,
                "source": "human",
            })

    # Credential-stuffing bots. Two profiles so the task isn't a giveaway:
    #  - loud: big fast bursts of failures against many users (easy to catch)
    #  - stealthy "low-and-slow": small, slow, occasionally-successful attempts
    #    against few users -- these overlap human behaviour and are where every
    #    model loses recall.
    for a in range(n_attack_ips):
        ip = f"10.0.{a}.99"
        stealthy = a % 3 == 0
        if stealthy:
            intensity = rng.randint(10, 25)
            burst_minutes = rng.randint(20, 45)
            users = rng.randint(2, 5)
            fail_rate = 0.6
        else:
            intensity = rng.randint(40, 200)
            burst_minutes = rng.randint(3, 40)
            users = n_users
            fail_rate = 0.98
        start = rng.randint(1, 4000)
        for _ in range(intensity):
            rows.append({
                "user_id": f"user_{rng.randint(0, users)}",
                "ip_address": ip,
                "timestamp": base + timedelta(minutes=start + rng.randint(0, burst_minutes)),
                "success": rng.random() > fail_rate,
                "source": "bot",
            })
    return pd.DataFrame(rows)


def labeled_window_features(df: pd.DataFrame, window: str = "1min") -> pd.DataFrame:
    """Same windowed features as the product, plus a ground-truth window label."""
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["failure"] = (~df["success"].astype(bool)).astype(int)
    df["is_bot"] = (df["source"] == "bot").astype(int)
    df["time_window"] = df["timestamp"].dt.floor(window)

    g = df.groupby(["ip_address", "time_window"])
    feat = g.agg(
        attempts=("success", "count"),
        failures=("failure", "sum"),
        unique_users=("user_id", "nunique"),
        bot_frac=("is_bot", "mean"),
    ).reset_index()
    feat["failure_rate"] = feat["failures"] / feat["attempts"]

    base = feat.groupby("ip_address")["attempts"].mean().rename("ip_avg_attempts").reset_index()
    feat = feat.merge(base, on="ip_address", how="left")
    feat["burst_ratio"] = feat["attempts"] / (feat["ip_avg_attempts"] + 1e-6)
    feat["label"] = (feat["bot_frac"] >= 0.5).astype(int)   # window is an attack window
    return feat


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #
def compute_metrics(y_true, y_pred, y_score) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4) if len(set(y_true)) > 1 else None,
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 4) if len(set(y_true)) > 1 else None,
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


# --------------------------------------------------------------------------- #
# Model wrappers: fit on NORMAL rows, return (pred in {0,1}, attack score)
# --------------------------------------------------------------------------- #
def _iso(Xall, Xt):
    # IsolationForest is unsupervised: fit on the full (mixed, unlabeled) traffic
    # and let contamination represent the expected anomaly fraction. Fitting it on
    # clean-only data collapses its decision threshold.
    m = IsolationForest(n_estimators=200, contamination=0.08, random_state=SEED).fit(Xall)
    return (m.predict(Xt) == -1).astype(int), -m.score_samples(Xt)


def _lof(Xn, Xt):
    m = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(Xn)
    return (m.predict(Xt) == -1).astype(int), -m.score_samples(Xt)


def _ocsvm(Xn, Xt):
    m = OneClassSVM(kernel="rbf", gamma="scale", nu=0.08).fit(Xn)
    return (m.predict(Xt) == -1).astype(int), -m.decision_function(Xt)


def _rule(Xn, Xt, raw_test):
    """Non-ML baseline: the hand-written thresholds from src/main.py."""
    a, fr, br = raw_test["attempts"], raw_test["failure_rate"], raw_test["burst_ratio"]
    pred = ((a >= 15) | (fr >= 0.8) | (br >= 3)).astype(int).to_numpy()
    score = (
        np.clip(a / 15, 0, 2) / 2 + fr + np.clip(br / 3, 0, 2) / 2
    ).to_numpy()
    return pred, score


def _split(feat: pd.DataFrame):
    train, test = train_test_split(
        feat, test_size=0.30, random_state=SEED, stratify=feat["label"]
    )
    # Scaler is fit on normal traffic only (we don't get to see labels at scale-time
    # in production). Xn = normal-only (for the semi-supervised models); Xall = full
    # mixed training set (for IsolationForest's unsupervised use).
    scaler = StandardScaler().fit(train[train["label"] == 0][FEATURES])
    Xn = scaler.transform(train[train["label"] == 0][FEATURES])
    Xall = scaler.transform(train[FEATURES])
    Xt = scaler.transform(test[FEATURES])
    return train, test, Xn, Xall, Xt


def run(save: bool = True) -> dict:
    feat = labeled_window_features(simulate_labeled())
    train, test, Xn, Xall, Xt = _split(feat)
    y = test["label"].to_numpy()

    models = {
        "IsolationForest": lambda: _iso(Xall, Xt),
        "LocalOutlierFactor": lambda: _lof(Xn, Xt),
        "OneClassSVM": lambda: _ocsvm(Xn, Xt),
        "RuleBaseline": lambda: _rule(Xn, Xt, test),
    }
    results = {name: compute_metrics(y, *fn()) for name, fn in models.items()}

    dataset = {
        "windows_total": int(len(feat)),
        "attack_windows": int(feat["label"].sum()),
        "test_windows": int(len(test)),
        "test_attack_windows": int(test["label"].sum()),
        "seed": SEED,
    }
    out = {"dataset": dataset, "results": results}
    if save:
        (ROOT / "eval").mkdir(exist_ok=True)
        (ROOT / "eval" / "metrics.json").write_text(json.dumps(out, indent=2))
    return out


def _print(out: dict) -> None:
    d = out["dataset"]
    print(f"\nDataset: {d['windows_total']} windows "
          f"({d['attack_windows']} attack) | test: {d['test_windows']} "
          f"({d['test_attack_windows']} attack) | seed={d['seed']}\n")
    hdr = f"{'Model':<20}{'Prec':>7}{'Recall':>8}{'F1':>7}{'FPR':>7}{'ROC':>7}{'PR':>7}"
    print(hdr); print("-" * len(hdr))
    for name, m in out["results"].items():
        print(f"{name:<20}{m['precision']:>7.2f}{m['recall']:>8.2f}{m['f1']:>7.2f}"
              f"{m['false_positive_rate']:>7.2f}"
              f"{(m['roc_auc'] or 0):>7.2f}{(m['pr_auc'] or 0):>7.2f}")
    print()


if __name__ == "__main__":
    _print(run())
