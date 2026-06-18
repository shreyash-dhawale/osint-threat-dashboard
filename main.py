import sys, time, re, argparse, pandas as pd
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from modules.validator import detect_type
from modules.scorer import calculate_score
from modules.history import save_scan, get_history, compare_scans
from modules.threats_feed import hunt
from modules import virustotal, otx, shodan_lookup

def generate_report(target, target_type, results):
    import os
    os.makedirs("reports", exist_ok=True)
    env      = Environment(loader=FileSystemLoader("templates"))
    template = env.get_template("report.md.j2")
    rendered = template.render(
        target=target, target_type=target_type,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        results=results)
    safe = target.replace("/","_").replace(".","_")
    path = f"reports/{safe}.md"
    with open(path,"w") as f: f.write(rendered)
    return path

def analyse(target):
    target      = target.strip()
    target_type = detect_type(target)
    if target_type == "unknown":
        print(f"  [SKIP] {target} — cannot detect type")
        return None
    print(f"\n  Target : {target}")
    print(f"  Type   : {target_type.upper()}")
    print(f"  Querying VirusTotal...")
    vt_result  = virustotal.query(target, target_type)
    print(f"  Querying AlienVault OTX...")
    otx_result = otx.query(target, target_type)
    shodan_result = None
    if target_type == "ip":
        print(f"  Querying Shodan...")
        shodan_result = shodan_lookup.query(target, target_type)
    results    = {"virustotal":vt_result,"otx":otx_result,"shodan":shodan_result}
    score_data = calculate_score(vt_result, otx_result, shodan_result)
    results["score_data"] = score_data
    save_scan(target, target_type, score_data, results)
    path = generate_report(target, target_type, results)
    print(f"  Score  : {score_data['score']}/100 — {score_data['verdict']}")
    cmp = compare_scans(target)
    if cmp and cmp["total_scans"] > 1:
        print(f"  Trend  : {cmp['trend']} "
              f"({cmp['first_score']} → {cmp['latest_score']})")
    print(f"  Report → {path}")
    return {"Target":target,"Type":target_type,
            "Score":score_data["score"],"Verdict":score_data["verdict"]}

def run_pipeline(targets):
    records = []
    for t in targets:
        r = analyse(t)
        if r: records.append(r)
        time.sleep(1)
    if records:
        df = pd.DataFrame(records)
        df.to_csv("reports/scan_summary.csv", index=False)
        print(f"\n--- Summary ---")
        print(df[["Target","Score","Verdict"]].to_string(index=False))

def main():
    parser = argparse.ArgumentParser(description="OSINT Threat Dashboard")
    parser.add_argument("targets", nargs="*")
    parser.add_argument("--file","-f")
    parser.add_argument("--interactive","-i", action="store_true")
    parser.add_argument("--hunt", choices=["feodo","urlhaus","threatfox"])
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()

    if args.hunt:
        iocs = hunt(args.hunt, args.limit)
        if iocs: run_pipeline(iocs)
    elif args.file:
        with open(args.file) as f:
            targets = [l.strip() for l in f
                       if l.strip() and not l.startswith("#")]
        run_pipeline(targets)
    elif args.interactive:
        print("Interactive Mode — blank line to start")
        targets = []
        while True:
            e = input("Target: ").strip()
            if not e: break
            targets.append(e)
        if targets: run_pipeline(targets)
    elif args.targets:
        run_pipeline(args.targets)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()