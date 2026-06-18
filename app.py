from flask import Flask, render_template, request, jsonify
import time, json
from modules.validator import detect_type
from modules.scorer import calculate_score
from modules.history import save_scan, get_history, compare_scans, init_db
from modules import virustotal, otx, shodan_lookup
import os
os.makedirs("data",    exist_ok=True)
os.makedirs("reports", exist_ok=True)

app = Flask(__name__)

def run_scan(target):
    target      = target.strip()
    target_type = detect_type(target)
    if target_type == "unknown":
        return {"error": f"Cannot detect type for: {target}"}
    vt_result     = virustotal.query(target, target_type)
    time.sleep(1)
    otx_result    = otx.query(target, target_type)
    shodan_result = None
    if target_type == "ip":
        time.sleep(1)
        shodan_result = shodan_lookup.query(target, target_type)
    results = {"virustotal":vt_result,"otx":otx_result,"shodan":shodan_result}
    score_data = calculate_score(vt_result, otx_result, shodan_result)
    results["score_data"] = score_data
    save_scan(target, target_type, score_data, results)
    return {"target":target,"type":target_type,
            "results":results,"score":score_data}

@app.route("/")
def index(): return render_template("index.html", active="scan")

@app.route("/history")
def history():
    return render_template("history.html",
                           active="history", scans=get_history(limit=100))

@app.route("/analytics")
def analytics(): return render_template("analytics.html", active="analytics")

@app.route("/scan", methods=["POST"])
def scan():
    data   = request.get_json()
    target = data.get("target","").strip()
    if not target: return jsonify({"error":"No target provided"}), 400
    return jsonify(run_scan(target))

@app.route("/api/history")
def api_history():
    return jsonify(get_history(target=request.args.get("target"), limit=50))

@app.route("/api/analytics")
def api_analytics():
    scans    = get_history(limit=500)
    verdicts = {}
    types    = {}
    scores   = []
    for s in scans:
        v = s.get("verdict","UNKNOWN")
        verdicts[v] = verdicts.get(v,0) + 1
        t = s.get("target_type","unknown")
        types[t] = types.get(t,0) + 1
        scores.append(s.get("score") or 0)
    top = sorted([{"target":s["target"],"type":s["target_type"],
                   "score":s.get("score",0),"verdict":s.get("verdict")}
                  for s in scans],
                 key=lambda x:x["score"], reverse=True)[:5]
    return jsonify({
        "total":     len(scans),
        "verdicts":  verdicts,
        "types":     types,
        "avg_score": round(sum(scores)/len(scores)) if scores else 0,
        "top":       top,
    })

@app.route("/api/compare")
def api_compare():
    target = request.args.get("target")
    if not target: return jsonify({"error":"No target"}), 400
    return jsonify(compare_scans(target) or {"message":"Not enough scans"})

if __name__ == "__main__":
    init_db()
    import os
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)