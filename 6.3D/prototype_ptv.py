
# Requires: Python 3.9+ and Flask
#   pip install flask
#
# Run:
#   python prototype_ptv.py            # start server on http://127.0.0.1:8000
#   python prototype_ptv.py demo       # run end-to-end demo (starts server in background)
#   python prototype_ptv.py --port 9000

import sys, os, json, hmac, hashlib, base64, threading, time
from datetime import datetime, timezone
from flask import Flask, request as flask_request, jsonify

APP_SECRET = b"PTV_DEMO_HMAC_KEY"  # HMAC key for signing manifest (demo)
PORT = 8000

app = Flask(__name__)

# ---------------- In-memory state (demo) ----------------
seen_nonces = set()      # {(readerId, readerNonce, deviceNonce)}
last_batch_hash = {}     # {source: prevHash}
UPDATE_VERSION = "1.2.3"
ARTEFACTS = [
    {"name":"validator-fw.bin",
     "sha256": hashlib.sha256(b"demo-binary-content-v1.2.3").hexdigest(),
     "url": "https://proto.ptv.local/updates/validator-fw-1.2.3.bin"},
    {"name":"config.json",
     "sha256": hashlib.sha256(b'{"offlineWindowSec":45,"riskCap":5}').hexdigest(),
     "url": "https://proto.ptv.local/updates/config-1.2.3.json"},
]

def canonical_json(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()

def sign_manifest(obj):
    body = canonical_json(obj)
    sig = hmac.new(APP_SECRET, body, hashlib.sha256).digest()
    return base64.b64encode(sig).decode()

@app.route("/")
def home():
    return jsonify({"status":"ok","endpoints":[
        "POST /api/tap/authorise",
        "GET  /api/update/manifest?cohort=GATES-RING-1",
        "POST /api/update/report",
        "POST /api/logs/ingest"
    ]})

# ---------------- Endpoints ----------------
@app.route("/api/tap/authorise", methods=["POST"])
def tap_authorise():
    try:
        data = flask_request.get_json(force=True)
    except Exception:
        return jsonify({"error":"INVALID_JSON"}), 400

    required = ["readerId","tapAt","token","readerNonce","deviceNonce","fwVersion","clock"]
    missing = [k for k in required if k not in data]
    if missing:
        return jsonify({"error":"MISSING_FIELDS","fields":missing}), 400

    readerId = data["readerId"]
    tup = (readerId, data["readerNonce"], data["deviceNonce"])
    risk_flags = []

    # Anti-replay: same tuple seen => DENY
    if tup in seen_nonces:
        return jsonify({
            "decision":"DENY",
            "offlineWindowSec":0,
            "riskFlags":["REPLAY"],
            "fareCents":0,
            "reason":"REPLAY_DETECTED"
        }), 200
    seen_nonces.add(tup)

    # Clock skew check (basic, ±5s)
    try:
        reader_clock = datetime.fromisoformat(data["clock"].replace("Z","+00:00"))
        now = datetime.now(timezone.utc)
        skew = abs((now - reader_clock.astimezone(timezone.utc)).total_seconds())
        if skew > 5:
            risk_flags.append("CLOCK_SKEW")
    except Exception:
        risk_flags.append("BAD_CLOCK")

    # Simple fare stub
    resp = {
        "decision":"APPROVE",
        "offlineWindowSec":45,
        "riskFlags":risk_flags,
        "fareCents":320
    }
    return jsonify(resp), 200

@app.route("/api/update/manifest", methods=["GET"])
def update_manifest():
    cohort = flask_request.args.get("cohort")
    if not cohort:
        return jsonify({"error":"MISSING_COHORT"}), 400
    manifest = {
        "cohort": cohort,
        "version": UPDATE_VERSION,
        "artefacts": ARTEFACTS,
        "signedAt": datetime.now(timezone.utc).isoformat()
    }
    manifest["signature"] = sign_manifest(manifest)
    return jsonify(manifest), 200

@app.route("/api/update/report", methods=["POST"])
def update_report():
    try:
        data = flask_request.get_json(force=True)
    except Exception:
        return jsonify({"error":"INVALID_JSON"}), 400
    required = ["readerId","version","status","ts"]
    if any(k not in data for k in required):
        return jsonify({"error":"MISSING_FIELDS"}), 400
    return ("", 204)

@app.route("/api/logs/ingest", methods=["POST"])
def logs_ingest():
    try:
        data = flask_request.get_json(force=True)
    except Exception:
        return jsonify({"error":"INVALID_JSON"}), 400
    required = ["source","ts","entries","batchHash","prevBatchHash"]
    if any(k not in data for k in required):
        return jsonify({"error":"MISSING_FIELDS"}), 400

    source = data["source"]
    # Recompute expected batch hash: sha256(json(entries) + ts)
    try:
        entries_bytes = json.dumps(data["entries"], separators=(",",":")).encode()
        expected = hashlib.sha256(entries_bytes + data["ts"].encode()).hexdigest()
    except Exception as e:
        return jsonify({"error":"BAD_ENTRIES","details":str(e)}), 400

    if expected != data["batchHash"]:
        return jsonify({"error":"TAMPERED","expected":expected,"got":data["batchHash"]}), 400

    # Chain check
    prev = last_batch_hash.get(source, "0000000000000000")
    if data["prevBatchHash"] != prev:
        return jsonify({"error":"CHAIN_MISMATCH","expectedPrev":prev,"gotPrev":data["prevBatchHash"]}), 400

    last_batch_hash[source] = data["batchHash"]
    return ("", 202)

# ---------------- Demo client helpers ----------------
def _http_request(method, url, body=None, headers=None):
    import urllib.request, urllib.error
    req = urllib.request.Request(url, data=body, method=method)
    if headers:
        for k,v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.getcode(), resp.read()
    except urllib.error.HTTPError as e:
        # Return error status + body so the demo keeps going
        try:
            return e.code, e.read()
        except Exception:
            return e.code, str(e).encode()
    except urllib.error.URLError as e:
        return 0, str(e).encode()

def run_demo(base="http://127.0.0.1:8000"):
    print("== DEMO START ==")

    # 1) Tap authorise (OK) then replay (DENY)
    tap = {
        "readerId": "STN-GATE-001",
        "tapAt": datetime.now(timezone.utc).isoformat(),
        "token": "ZXhhbXBsZS10b2tlbg",
        "readerNonce": "rNce-1c6a0d",
        "deviceNonce": "dNce-88aa77",
        "fwVersion": "1.2.3",
        "clock": datetime.now(timezone.utc).isoformat()
    }
    body = json.dumps(tap).encode()
    code, data = _http_request("POST", base+"/api/tap/authorise", body, {"Content-Type":"application/json"})
    print("Tap #1:", code, data.decode())
    code, data = _http_request("POST", base+"/api/tap/authorise", body, {"Content-Type":"application/json"})
    print("Tap REPLAY:", code, data.decode())

    # 2) Get manifest and verify signature locally (HMAC demo)
    code, data = _http_request("GET", base+"/api/update/manifest?cohort=GATES-RING-1")
    manifest = json.loads(data.decode())
    sig = manifest.pop("signature")
    expected = base64.b64encode(hmac.new(APP_SECRET, json.dumps(manifest, separators=(',',':'), sort_keys=True).encode(), hashlib.sha256).digest()).decode()
    print("Manifest:", "signature OK" if expected == sig else "signature BAD")

    # 3) Post update report
    report = {"readerId":"STN-GATE-001","version":manifest["version"],"status":"APPLIED","ts":datetime.now(timezone.utc).isoformat()}
    code, _ = _http_request("POST", base+"/api/update/report", json.dumps(report).encode(), {"Content-Type":"application/json"})
    print("Update report status:", code)

    # 4) Log ingest OK, then tamper
    entries = [
        {"ts": datetime.now(timezone.utc).isoformat(), "level":"INFO","event":"TAP_OK","data":{"fareCents":320}},
        {"ts": datetime.now(timezone.utc).isoformat(), "level":"SECURITY","event":"CLOCK_DRIFT","data":{"skewMs":250}},
    ]
    ts = datetime.now(timezone.utc).isoformat()
    batchHash = hashlib.sha256(json.dumps(entries, separators=(",",":")).encode() + ts.encode()).hexdigest()
    batch = {"source":"STN-GATE-001","ts":ts,"entries":entries,"batchHash":batchHash,"prevBatchHash":"0000000000000000"}
    code, _ = _http_request("POST", base+"/api/logs/ingest", json.dumps(batch).encode(), {"Content-Type":"application/json"})
    print("Log ingest #1:", code)

    # Tamper: change fareCents without updating hash → should return 400 TAMPERED
    entries[0]["data"]["fareCents"] = 999
    tampered = {"source":"STN-GATE-001","ts":ts,"entries":entries,"batchHash":batchHash,"prevBatchHash":batchHash}
    code, data = _http_request("POST", base+"/api/logs/ingest", json.dumps(tampered).encode(), {"Content-Type":"application/json"})
    print("Log ingest tampered:", code, data.decode())

    print("== DEMO END ==")

def _start_server_in_thread(port=8000):
    thr = threading.Thread(target=lambda: app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False))
    thr.daemon = True
    thr.start()
    time.sleep(0.8)
    return thr

if __name__ == "__main__":
    args = sys.argv[1:]
    port = 8000
    if "--port" in args:
        try:
            port = int(args[args.index("--port")+1])
        except Exception:
            pass

    if len(args) and args[0] == "demo":
        _start_server_in_thread(port)
        run_demo(f"http://127.0.0.1:{port}")
    else:
        app.run(host="127.0.0.1", port=port, debug=False)
