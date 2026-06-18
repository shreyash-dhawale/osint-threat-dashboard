def calculate_score(vt_result, otx_result, shodan_result = None):
    score = 0
    breakdown = {}

    vt_score = 0
    if vt_result and "malicious" in vt_result:
        malicious = vt_result.get("malicious", 0)
        total = vt_result.get("total_engines", 1)
        ratio = malicious/total if total > 0 else 0
        if malicious >= 20: vt_score = 50
        elif malicious >= 10: vt_score = 40
        elif malicious >= 5: vt_score = 30
        elif malicious >= 3: vt_score = 20
        elif malicious >= 1: vt_score = 10
        if ratio > 0.5 and vt_score < 30: vt_score += 10
    breakdown["virustotal"] = vt_score
    score += vt_score

    otx_score = 0
    if otx_result and "pulse_count" in otx_result:
        pulses = otx_result.get("pulse_count", 0)
        if pulses >= 20: otx_score = 30
        elif pulses >= 10: otx_score = 25
        elif pulses >= 5: otx_score = 20
        elif pulses >= 2: otx_score = 15
        elif pulses >= 1: otx_score = 8
    breakdown["otx"] = otx_score
    score += otx_score

    sh_score = 0
    if shodan_result and "open_ports" in shodan_result:
        ports = shodan_result.get("open_ports", [])
        vulns = shodan_result.get("vulns", [])
        risky = {21, 22, 23, 25, 445, 3389, 4444, 6666, 6667, 8080}
        risky_open = len([p for p in ports if p in risky])
        if vulns: sh_score += 12
        if risky_open >= 3: sh_score += 8
        elif risky_open >= 1: sh_score += 4
        if len(ports) >= 10: sh_score += 3
        sh_score = min(sh_score, 20)
    breakdown["shodan"] = sh_score
    score += sh_score

    score = min(score, 100)
    if score >= 75: verdict = "CRITICAL"
    elif score >= 50: verdict = "HIGH"
    elif score >= 25: verdict = "MEDIUM"
    elif score >= 1: verdict = "LOW"
    else: verdict = "CLEAN"

    return {
        "score" : score,
        "verdict" : verdict,
        "breakdown" : breakdown
    }