<div align="center">

# 🤖 AI Credential Stuffing Detector
### Distinguishing Human Logins from Bot Attacks Using Machine Learning

A Python-based anomaly detection system that analyzes simulated login traffic per IP address and classifies attempts as **human or bot** using an **Isolation Forest** model — with both a Streamlit web UI and a Tkinter desktop app.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-IsolationForest-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-UI-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![Tkinter](https://img.shields.io/badge/Tkinter-Desktop_App-3776AB?style=for-the-badge&logo=python&logoColor=white)

</div>

---

## How It Works

1. Login events are simulated or submitted — each with a `user_id`, `ip_address`, `timestamp`, and `success` flag
2. Events are bucketed into **1-minute time windows per IP** and four features are extracted: `attempts`, `failure_rate`, `unique_users`, `burst_ratio`
3. An **Isolation Forest** model is trained on a normal baseline and scores each window as normal or anomalous
4. Windows flagged as anomalous are written to `logs/alerts.log` with a human-readable reason
5. The verdict — **HUMAN** or **AI** — is displayed instantly in the UI

**Detection signals:** 🔢 High attempt count · ❌ High failure rate · 👥 Many targeted users · ⚡ Burst behavior

---

## Evaluation

The detector is unsupervised, but the traffic has ground truth (every event is human or bot), so detection quality is **measured**, not asserted. `src/evaluate.py` builds a labeled simulation of ~120 human IPs plus 8 bot IPs — a mix of loud bursts and stealthy *low-and-slow* attempts — extracts the same per-IP/per-minute windows the product uses, and evaluates on a held-out split.

**Methodology.** 70/30 stratified split, seed 42. Each model is fit the way it's designed to be used: **Isolation Forest** on the full (mixed, unlabeled) training traffic; **One-Class SVM** and **LOF** on normal traffic only (semi-supervised); the **rule baseline** (the thresholds from `src/main.py`) needs no fitting. Features are standardized with a scaler fit on normal traffic. Metrics are computed at each model's own default threshold, plus ROC-AUC / PR-AUC over the continuous anomaly score.

Test set: **212 windows, 59 of them attacks.**

| Model | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|-------|:---------:|:------:|:--:|:---:|:-------:|:------:|
| Isolation Forest | 1.00 | 0.37 | 0.54 | 0.00 | 1.00 | 1.00 |
| **Local Outlier Factor** | **1.00** | **1.00** | **1.00** | **0.00** | **1.00** | **1.00** |
| One-Class SVM | 0.28 | 1.00 | 0.44 | 1.00 | 1.00 | 1.00 |
| Rule baseline (`src/main.py`) | 0.72 | 0.90 | 0.80 | 0.14 | 0.94 | 0.86 |

**What this actually shows — the interesting part is the threshold, not the ranking.** Every ML model *ranks* attacks near-perfectly (ROC-AUC ≈ 1.00) — the window features separate cleanly. But at their **default operating points** they behave completely differently: Isolation Forest is far too conservative and misses 63% of attacks (recall 0.37), One-Class SVM flags *everything* (100% false-positive rate), and Local Outlier Factor happens to land right. Even a four-line rule baseline reaches 0.80 F1 and beats Isolation Forest's default threshold. The takeaway a detector like this teaches: **for anomaly detection, calibrating the decision threshold matters more than picking the model.**

**Honesty note.** These numbers are on *labeled simulated* traffic, so the AUCs are high because the simulation is separable: simulated humans almost never log in twice in the same minute. The split is by window, not by IP, so the same attacker IPs appear in both the training and test sets. The apps use Isolation Forest, which missed 63% of attack windows here. Real login streams are noisier — treat this as a controlled model comparison, not a production SLA. Reproduce with:

```bash
python -m src.evaluate      # prints the table above, writes eval/metrics.json
```

---

## Setup

**Requirements:** Python 3.11+ · pip

**1. Clone & install**
```bash
git clone https://github.com/aminabk99/ai_credential_detector
cd ai_credential_detector
python -m venv venv && source venv/Scripts/activate  # Windows
pip install -r requirements.txt
```

**2. Run the Streamlit web UI**
```bash
streamlit run app.py
```

**3. Run the desktop app**
```bash
python desktop_app.py
```

**4. Run the pipeline directly**
```bash
mkdir logs
python src/main.py
```
Check `logs/alerts.log` for output.

---

## Project Structure

## Project Structure

```
ai_credential_detector/
├── src/
│   ├── auth_simulator.py     # Generates simulated human + bot login events
│   ├── feature_extractor.py  # Extracts windowed IP-level features
│   ├── train_model.py        # Trains and saves the Isolation Forest model
│   ├── ml_detector.py        # Loads model, runs predictions, scores risk
│   ├── evaluate.py           # Labeled eval + 4-model benchmark (precision/recall/AUC)
│   └── main.py               # End-to-end pipeline runner
├── tests/                    # pytest — feature extraction, metrics, harness
├── .github/workflows/        # CI — pytest + eval harness on every push
├── requirements.txt          # Pinned dependencies
├── app.py                    # Streamlit interactive web UI
├── desktop_app.py            # Tkinter offline desktop UI
├── models/                   # Saved model (.pkl)
├── logs/                     # Alert output
└── data/                     # Login event CSVs
```

---

## Hardest Part
**Tuning the Isolation Forest contamination parameter** — setting it too low missed real attacks, too high flooded the alerts log with false positives. Getting the burst ratio feature right was the key to separating human pauses from machine-speed requests.

## Most Interesting
**The same IP address looks completely different depending on the time window.** A human logging in twice a minute apart is normal; a bot doing 150 attempts in 30 seconds from the same IP is unmistakable — and the model learns to see exactly that boundary.

Building the evaluation surfaced a second lesson: across four models the *ranking* of attacks was near-perfect, but their *default thresholds* ranged from missing 63% of attacks to flagging 100% of traffic. Threshold calibration, not model choice, was the real lever.

---

## Future Improvements
- ✅ Labeled evaluation + model benchmark — *done* (`src/evaluate.py`)
- Threshold calibration: pick the operating point from the PR curve for a target false-positive rate, instead of a fixed `contamination`
- Live log ingestion instead of simulation
- Per-user behavioral baselines (not just per-IP)
- Severity tiers with email or Slack alerting

---

<div align="center">
  <sub>Built by <a href="https://github.com/aminabk99">Amina Bilal</a> · <a href="https://linkedin.com/in/amina-bilal-926340382">LinkedIn</a></sub>
</div>
