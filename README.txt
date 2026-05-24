# Hybrid Network Intrusion Detection System (Hybrid IDS)

> A real-time, AI-powered network intrusion detection system that combines rule-based detection with machine learning anomaly detection, featuring a live web dashboard for monitoring, alerting, and active response.

---

## Table of Contents

1. Project Overview
2. Technologies and Libraries
3. Project Structure
4. System Requirements
5. Installation and Setup
6. Running the Project

---

1. Project Overview

The **Hybrid IDS** is a graduation project that implements a working Network Intrusion Detection System. The system monitors live network traffic in real time, detects suspicious or malicious activity, and allows the operator to take immediate action — all through an interactive web dashboard.

### What the System Does

- **Captures live network packets** from the host machine's network interface using Scapy.
- **Detects attacks** using two parallel engines that run simultaneously:
  - A **Rule-Based Engine** that applies deterministic thresholds for known attack patterns (SYN Flood, Port Scan, Brute Force).
  - An **AI Anomaly Detector** (Isolation Forest) trained on normal traffic that flags unusual behaviour not covered by rules.
- **Generates alerts** with severity levels (HIGH, MEDIUM, LOW) and confidence scores.
- **Blocks malicious IPs** automatically or on operator command using `iptables` firewall rules.
- **Whitelists safe IPs** to suppress false alerts from known-safe sources.
- **Learns from operator feedback** — when the operator marks an alert as a false positive, the system accumulates this feedback and automatically retrains the AI model to improve over time.
- **Presents everything** through a clean web dashboard with live monitoring, analytics charts, blocked IP management, and a whitelist manager.

### Why This Design

A pure rule-based system can only detect attacks it was explicitly programmed for. A pure AI system has no guaranteed behaviour for known threats. The **hybrid approach** combines the precision and reliability of rules with the broader coverage of AI, giving the best of both worlds.

---

2. Technologies and Libraries

| Category             |      Technology           |             Purpose                  |
|----------------------|---------------------------|--------------------------------------|
|      Language        |    Python 3.11            |         All backend logic            |
|    Packet Capture    |       Scapy               |  Live network packet sniffing        |
|   Machine Learning   |    scikit-learn           |  Isolation Forest anomaly detection  |
|   Data Processing    |    pandas, NumPy          | Feature extraction and data handling |
|  Model Persistence   |       joblib              |  Saving and loading trained models   |
|    Web Framework     |       Flask               |  REST API and dashboard server       |
|      Frontend        |   HTML, CSS, JavaScript   |  Single-page dashboard application   |
|       Charts         |      Chart.js             |      Analytics visualisations        |
| Firewall Integration |    iptables (Linux)       |     IP blocking and unblocking       |
|      Evaluation      |   matplotlib, seaborn     | Confusion matrices and result plots  |

---

3. Project Structure

```
hybrid-ids/
│
├── ai/                          # AI and intelligence modules
│   ├── anomaly_detector.py      # Loads the Isolation Forest model and scores live traffic
│   ├── capture_baseline.py      # Script to collect normal traffic for training
│   ├── feature_extractor.py     # Extracts the 8 features used by the AI model
│   ├── ip_blocker.py            # Wraps iptables to block/unblock IPs
│   ├── ip_whitelist.py          # Manages the whitelist of safe IPs
│   └── retrainer.py             # Retrains the model using operator feedback
│
├── core/                        # Core detection engine
│   ├── ids_runner.py            # Main IDS loop — starts packet capture
│   ├── ids.py                   # IDS controller — connects all layers
│   ├── detector.py              # Combines rule and AI results
│   ├── rules.py                 # Rule definitions (SYN Flood, Port Scan, etc.)
│   ├── tracker.py               # Per-IP state tracking
│   ├── aggregator.py            # Aggregates traffic statistics per time window
│   ├── alert_manager.py         # Cooldown gating, severity escalation, alert dispatch
│   ├── severity_tracker.py      # Prevents severity de-escalation within a session
│   ├── filters.py               # Packet pre-filtering
│   └── logger.py                # Writes alerts to log file
│
├── dashboard/                   # Web dashboard
│   ├── app.py                   # Flask application and all REST API endpoints
│   ├── templates/
│   │   └── index.html           # Single-page dashboard (HTML + CSS + JavaScript)
│   └── static/
│       └── chart.umd.min.js     # Chart.js library (bundled, no internet needed)
│
├── models/                      # Trained model files
│   ├── live_isolation_forest.pkl  ← ACTIVE MODEL (loaded on every start)
│   ├── live_scaler.pkl            ← ACTIVE SCALER (pair to the model above)
│   └── feature_cols.pkl           # Feature column names for evaluation scripts
│
├── datasets/
│   ├── raw/
│   │   ├── KDDTrain+.txt        # KDD Cup 99 training benchmark dataset
│   │   └── KDDTest+.txt         # KDD Cup 99 test benchmark dataset
│   └── processed/
│       ├── baseline_live.csv    # Captured normal traffic (used for training)
│       ├── baseline_live_new.csv # Improved baseline (used by final training script)
│       ├── baseline_features.npy # NumPy version of baseline features
│       ├── test_data.csv        # Labelled test set for local evaluation
│       └── test_data_mixed.csv  # Mixed KDD test set for benchmark evaluation
│
├── feedback/                    # Runtime data (auto-generated, do not delete)
│   ├── alerts.json              # All alerts generated during this session
│   ├── feedback.json            # Operator feedback (false positives, safe marks)
│   ├── blocked_ips.json         # Currently blocked IPs with metadata
│   └── retrain_checkpoint.json  # Tracks when the last retraining occurred
│
├── config/
│   └── whitelist.json           # Whitelisted IPs (persists across restarts)
│
├── training/                    # Offline training and evaluation scripts
│   ├── train_live_model_final.py  # Final training script — run this to retrain
│   ├── evaluate_model.py          # Evaluate model on local test_data.csv
│   ├── evaluate_final_kdd.py      # Evaluate model against KDD benchmark
│   ├── evaluate_ai_final.py       # Full pipeline evaluation
│   ├── final_tune.py              # Threshold tuning experiments
│   ├── tune_model.py              # Model tuning experiments
│   └── verify_model_integration.py # Sanity check: model loads and works
│
├── logs/
│   └── ids_alerts.log           # Plain-text alert log (appended during runtime)
│
├── evaluation_results/          # Saved confusion matrix images
│   ├── ai_final_confusion_matrix.png
│   └── ai_final_kdd_confusion.png
│
├── requirements.txt             # All Python dependencies
├── run_ids.sh                   # Shell script to start the IDS engine
└── run_dashboard.sh             # Shell script to start the web dashboard
```

---

4. System Requirements

### Operating System

> **Linux is required.** The IDS uses `iptables` for firewall-based IP blocking and Scapy for raw packet capture. Both require Linux. Ubuntu 22.04 or Ubuntu 24.04 LTS are recommended.

### Python Version

```
Python 3.11 or higher
```

Check your Python version:
```
python3 --version

```

### Hardware

|     Resource      |                           Minimum                     |
|-------------------|-------------------------------------------------------|
|       RAM         |                            2 GB                       |
|     Storage       |            2 GB free (for datasets and models)        |
| Network Interface | Any active interface (e.g., `eth0`, `wlan0`, `ens33`) |

### System Packages

Install these before setting up the project:

```
sudo apt update
sudo apt install python3 python3-pip python3-venv iptables nmap hping3 -y

```

|    Package     |                          Purpose                           |
|----------------|------------------------------------------------------------|
| `python3-venv` |              Create isolated Python environments           |
|   `iptables`   |                Firewall control for IP blocking            |    
|      `nmap`    |  Network scanning (used for attack simulation in testing)  |
|     `hping3`   | Packet crafting (used for SYN flood simulation in testing) |

### Scapy Network Permissions

Scapy requires access to raw network sockets, which normally requires root. Instead of running the whole project as root, grant the specific permission to Python only:

```
# Find your virtual environment's Python binary first (see Section 6)
# Then run this command with the correct path:
sudo setcap cap_net_raw,cap_net_admin+eip /path/to/venv/bin/python3

```

> The exact path will be shown after you create the virtual environment. See [Section 6](#6-installation-and-setup) for the full command.

---

5. Installation and Setup

Follow these steps in order. Only needs to be done once.

### Step 1 — Clone or Extract the Project

If you received this as a zip file, extract it and open a terminal in the project folder:

```
cd hybrid-ids

```

If cloning from a repository:
```
git clone <repository-url>
cd hybrid-ids

```

### Step 2 — Create the Virtual Environment

```bash
python3 -m venv ids-env
```

This creates an isolated folder called `ids-env` that will contain all Python packages for this project, separate from your system Python.

### Step 3 — Activate the Virtual Environment

```
source ids-env/bin/activate

```

Your terminal prompt will change to show `(ids-env)` at the beginning, confirming the environment is active. **You must activate this every time you open a new terminal before running the project.**

To deactivate later (when you are done):
```
deactivate

```

### Step 4 — Install All Dependencies

```bash
pip install -r requirements.txt
```

This installs all required Python libraries listed in `requirements.txt`. This may take a few minutes on the first run.

### Step 5 — Grant Network Capture Permission to Python

This allows Scapy to capture packets without running as root:

```
sudo setcap cap_net_raw,cap_net_admin+eip $(which python3)

```

Or if you want to target the virtual environment's Python specifically:
```
sudo setcap cap_net_raw,cap_net_admin+eip ids-env/bin/python3

```

> **Note:** If you skip this step, the IDS will fail to capture packets and will print a permission error when starting.

### Step 6 — Verify the Model Files Exist

The active model files must be present before starting:

```
ls models/

```

You should see at minimum:
```
live_isolation_forest.pkl
live_scaler.pkl
feature_cols.pkl
```

If these files are missing, retrain the model using the training script (see [Section 10](#10-models-and-datasets)).

### Step 7 — Create Required Folders (if missing)

These folders are created automatically when the system runs, but you can create them manually to be safe:

```bash
mkdir -p feedback config logs evaluation_results
```

---

## 7. Running the Project

> **Important:** Always start the components in the correct order shown below. The IDS engine and the dashboard are two separate processes that run at the same time in separate terminals.

### Correct Start Order

```
Terminal 1          Terminal 2
─────────────       ─────────────
Start IDS     →     Start Dashboard
(captures packets)  (serves the web interface)
```

### Terminal 1 — Start the IDS Engine

```
# Activate the virtual environment
source ids-env/bin/activate


# Start the IDS
bash run_ids.sh
```

Or run directly with Python:
```
source ids-env/bin/activate
python3 -m core.ids_runner

```

You should see output like:
```
[IDS] Starting Hybrid IDS...
[AI] Anomaly detector loaded successfully (8 features)
[IDS] Listening on interface: eth0
[IDS] Rule engine active | AI engine active
```

The IDS is now capturing and analysing live network traffic.

### Terminal 2 — Start the Dashboard

Open a **new terminal window** (keep Terminal 1 running):

```
# Navigate to the project folder
cd hybrid-ids

# Activate the virtual environment
source ids-env/bin/activate

# Start the dashboard
run_dashboard.sh
```

Or run directly:
```
source ids-env/bin/activate
python3 dashboard/app.py
```

You should see:
```
* Running on http://0.0.0.0:5000
* Debug mode: on
```

### Step 3 — Open the Dashboard

Open your web browser and go to:

```
http://localhost:5000
```

The dashboard will load automatically.

---

## 8. Using the Dashboard

The dashboard has four tabs:

### Tab 1 — Live Monitoring
The main operational view. Shows all alerts in real time, updated every 8 seconds automatically.

Each alert shows:
- **Time** — when the alert was generated
- **Source IP** — the suspicious IP address
- **Attack Type** — what kind of attack was detected
- **Severity** — HIGH / MEDIUM / LOW
- **Confidence** — how certain the AI is (0–100%)
- **Actions** — four buttons per alert:

|     Button     |                     What it does                       |
|----------------|--------------------------------------------------------|
| False Positive | Marks the alert as a mistake; feeds into AI retraining |
|   Mark Safe    | Marks the source as safe for this session              |
|    Block IP    | Immediately adds an `iptables` DROP rule for this IP   |
|    Whitelist   | Permanently adds this IP to the safe list              |

### Tab 2 — Analytics
Shows three charts:
- Attack type distribution (doughnut chart)
- Severity distribution (doughnut chart)
- Alert volume over time (line chart)

### Tab 3 — Blocked IPs
Lists all currently blocked IP addresses with the reason and time of blocking. Each entry has an **Unblock** button that removes the firewall rule immediately.

### Tab 4 — Whitelist
Lists all whitelisted IPs. Each entry has a **Remove** button to take an IP off the whitelist if needed.

---

## 9. Important Files and Folders

|        File / Folder               |          What it is        |              Can you delete it?              |
|------------------------------------|----------------------------|----------------------------------------------|
| `models/live_isolation_forest.pkl` |     The active AI model    | ❌ Never — system won't start without it     |
|    `models/live_scaler.pkl`        |    The active data scaler  | ❌ Never — pair to the mode                  |
|    `config/whitelist.json`         |     Persisted whitelist    | ⚠️ Deleting clears all whitelisted IPs       |
|     `feedback/alerts.json`         |    All generated alerts    | ⚠️ Deleting clears alert history             |
| `feedback/feedback.json`           |     Operator feedback      | ⚠️ Deleting resets retraining data           |
| `feedback/blocked_ips.json`        |      Blocked IP log        | ⚠️ Deleting clears block history             |
| `feedback/retrain_checkpoint.json` |     Retraining timer       | ✅ Safe to delete (resets timer only)        |
| `logs/ids_alerts.log`              |    Plain-text alert log    | ✅ Safe to delete (new one created on start) |
| `datasets/raw/KDD*.txt`            |     Benchmark datasets     | ✅ Only needed for offline evaluation        |
| `evaluation_results/*.png`         |   Confusion matrix images  | ✅ Re-generated by evaluation scripts        |

---

## 10. Models and Datasets

### Active Model

The system loads exactly two model files every time it starts:

```
models/live_isolation_forest.pkl   ← Isolation Forest (300 estimators)
models/live_scaler.pkl             ← StandardScaler fitted on normal traffic
```

These were trained on 8 real-time network traffic features:
  
|         Feature     |                   Description                  |
|---------------------|------------------------------------------------|
| `syn_count`         |       Number of SYN packets from this IP       |
| `bf_count`          |    Number of failed login-style connections    |
| `unique_ports`      | Number of distinct destination ports contacted |
| `packet_rate`       |            Packets per second                  |
| `port_entropy`      |         Randomness in port selection           |
| `avg_inter_arrival` |           Average time between packets         |
| `syn_ratio`         |     Proportion of traffic that is SYN packets  |
| `unique_ratio`      |    Ratio of unique ports to total connections  |

### Retraining the Model

If you want to retrain the model from scratch (for example after collecting new baseline data):

```
source ids-env/bin/activate
python3 training/train_live_model_final.p
```

This will overwrite `models/live_isolation_forest.pkl` and `models/live_scaler.pkl` with a freshly trained model.

### Automatic Retraining (Feedback Loop)

The system retrains itself automatically while running. When the operator marks 12 or more alerts as false positives, and at least 3 minutes have passed since the last retraining, the system retrains the AI model in the background using the accumulated feedback. No manual action is needed.

After each automatic retraining, a timestamped backup model file is saved to the `models/` folder (e.g., `live_isolation_forest_20260514_1200.pkl`). These backups accumulate over time and can be deleted safely if disk space is a concern.

### Collecting a New Baseline

To capture fresh normal traffic for retraining:

```
source ids-env/bin/activate
python3 -m ai.capture_baseline

```

This runs for 90 minutes, collecting traffic samples every 2 seconds, and saves the result to `datasets/processed/baseline_live_new.csv`.

### Running Offline Evaluations

```
# Evaluate on the local labelled test set
python3 training/evaluate_model.py


# Evaluate against the KDD Cup 99 benchmark
python3 training/evaluate_final_kdd.py
```

---


## Notes for Evaluators

- The project was developed and tested on **Ubuntu 24.04 LTS** with **Python 3.11**.
- The AI model (`live_isolation_forest.pkl`) is already trained and included. You do **not** need to retrain it before running the system.
- All frontend assets including Chart.js are bundled locally in `dashboard/static/`. No internet connection is required to run the dashboard.
- The system uses **no database** — all persistent data is stored as JSON files in the `feedback/` and `config/` folders for simplicity and portability.
- Alert logs are written to both `feedback/alerts.json` (for the dashboard API) and `logs/ids_alerts.log` (plain text, for manual inspection).

---

## Project Information

| Project Title | Hybrid Network Intrusion Detection System
|     Type      | Graduation Project
|     Year      | 2026
|    Platform   | Linux (Ubuntu 24.04 LTS)
|    Language   | Python 3.11
|    License    | Academic use 

---

*© 2026 Desha3 — Hybrid Network Intrusion Detection System*
