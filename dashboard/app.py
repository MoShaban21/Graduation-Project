from flask import Flask, render_template, jsonify, request
import json, os, time, sys

# Add project root to Python path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

app = Flask(__name__)

FEEDBACK_FILE = "feedback/feedback.json"
ALERTS_FILE = "feedback/alerts.json"
WHITELIST_FILE = "config/whitelist.json"
BLOCKED_IPS_FILE = "feedback/blocked_ips.json"

os.makedirs("feedback", exist_ok=True)
os.makedirs("config", exist_ok=True)

# Create files if not exist
for f in [FEEDBACK_FILE, ALERTS_FILE, BLOCKED_IPS_FILE]:
    if not os.path.exists(f):
        with open(f, "w") as fh:
            json.dump([], fh)

if not os.path.exists(WHITELIST_FILE):
    with open(WHITELIST_FILE, "w") as fh:
        json.dump([], fh)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/alerts")
def get_alerts():
    try:
        with open(ALERTS_FILE) as f:
            return jsonify(json.load(f))
    except:
        return jsonify([])

@app.route("/api/feedback", methods=["POST"])
def post_feedback():
    data = request.json
    try:
        with open(FEEDBACK_FILE) as f:
            fb = json.load(f)
    except:
        fb = []
    
    fb.append({
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "src": data.get("src"),
        "attack_type": data.get("attack_type"),
        "severity": data.get("severity"),
        "confidence": data.get("confidence"),
        "action": data.get("action"),
    })
    
    with open(FEEDBACK_FILE, "w") as f:
        json.dump(fb, f, indent=2)
    # Auto Retrain if enough feedback
    try:
        from ai.retrainer import Retrainer
        r = Retrainer()
        if r.should_retrain():
            print("[Auto-Retrainer] Enough feedback collected → Starting auto retraining...")
            r.retrain(auto=True)
    except Exception as e:
        print(f"[Auto-Retrainer Error]: {e}")
    return jsonify({"status": "ok"})

@app.route("/api/block", methods=["POST"])
def block_ip_route():
    data = request.json
    src = data.get("src", "")
    if not src:
        return jsonify({"status": "error"}), 400
    try:
        from ai.ip_blocker import block_ip
        success = block_ip(src)
        return jsonify({"status": "ok" if success else "error"})
    except Exception as e:
        print(f"[Block Error] {e}")
        return jsonify({"status": "error"}), 500

@app.route("/api/unblock", methods=["POST"])
def unblock_ip_route():
    data = request.json
    ip = data.get("ip", "")
    if not ip:
        return jsonify({"status": "error"}), 400
    try:
        from ai.ip_blocker import unblock_ip
        success = unblock_ip(ip)
        return jsonify({"status": "ok" if success else "error"})
    except Exception as e:
        print(f"[Unblock Error] {e}")
        return jsonify({"status": "error"}), 500

# New Route: Get all blocked IPs
@app.route("/api/blocked")
def get_blocked_ips():
    try:
        from ai.ip_blocker import get_blocked_ips
        return jsonify(get_blocked_ips())
    except Exception as e:
        print(f"[Get Blocked Error] {e}")
        return jsonify([])

# ====================== WHITELIST ROUTES ======================
@app.route("/api/whitelist")
def get_whitelist():
    try:
        with open(WHITELIST_FILE) as f:
            return jsonify(json.load(f))
    except:
        return jsonify([])
    
@app.route("/api/whitelist", methods=["POST"])
def add_to_whitelist_route():
    data = request.json
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"status": "error"}), 400
    try:
        from ai.ip_whitelist import add_to_whitelist
        success = add_to_whitelist(ip)
        return jsonify({"status": "ok" if success else "error"})
    except Exception as e:
        print(f"[Whitelist Add Error] {e}")
        return jsonify({"status": "error"}), 500
    
@app.route("/api/whitelist/remove", methods=["POST"])
def remove_from_whitelist_route():
    data = request.json
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"status": "error"}), 400
    try:
        from ai.ip_whitelist import remove_from_whitelist
        success = remove_from_whitelist(ip)
        return jsonify({"status": "ok" if success else "error"})
    except Exception as e:
        print(f"[Whitelist Remove Error] {e}")
        return jsonify({"status": "error"}), 500


@app.route("/api/stats")
def get_stats():
    try:
        with open(ALERTS_FILE) as f:
            alerts = json.load(f)
        attack_types = {}
        severity = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in alerts:
            typ = a.get("attack_type", "Unknown")
            attack_types[typ] = attack_types.get(typ, 0) + 1
            sev = a.get("severity", "LOW")
            if sev in severity:
                severity[sev] += 1
        return jsonify({
            "total_alerts": len(alerts),
            "attack_types": attack_types,
            "severity": severity
        })
    except:
        return jsonify({"total_alerts": 0, "attack_types": {}, "severity": {}})

@app.route("/api/timeline")
def get_timeline():
    try:
        with open(ALERTS_FILE) as f:
            alerts = json.load(f)
        from collections import defaultdict
        counts = defaultdict(int)
        for alert in alerts:
            ts = str(alert.get("timestamp", ""))
            if len(ts) >= 16:
                minute = ts[:16]
                counts[minute] += 1
        result = [{"time": k, "count": v} for k, v in sorted(counts.items())][-60:]
        return jsonify(result)
    except:
        return jsonify([])

if __name__ == "__main__":
    app.run(debug=True, port=5000, host="0.0.0.0")
