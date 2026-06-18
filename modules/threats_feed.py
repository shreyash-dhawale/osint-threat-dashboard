import requests, json, os
from urllib.parse import urlparse
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.getenv("ABUSECH_API_KEY", "")
AUTH_HEADERS = {"Auth-Key": API_KEY, "Content-Type": "application/json"}

def fetch_feodo_ips(limit=20):
    """Feodo Tracker — no auth needed, still free"""
    try:
        r = requests.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
            timeout=15)
        r.raise_for_status()
        ips = [e["ip_address"] for e in r.json()[:limit]
               if "ip_address" in e]
        return {"source": "Feodo Tracker", "iocs": ips, "count": len(ips)}
    except Exception as e:
        return {"source": "Feodo Tracker", "error": str(e)}

def fetch_urlhaus(limit=20):
    """URLhaus — requires abuse.ch Auth-Key"""
    try:
        r = requests.get(
            f"https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/",
            headers=AUTH_HEADERS,
            timeout=15)
        r.raise_for_status()
        data   = r.json()
        urls   = [e.get("url", "") for e in data.get("urls", [])
                  if e.get("url_status") == "online"]
        domains = []
        for url in urls:
            d = urlparse(url).netloc
            if d and d not in domains:
                domains.append(d)
        return {"source": "URLhaus", "iocs": domains[:limit],
                "count": len(domains)}
    except Exception as e:
        return {"source": "URLhaus", "error": str(e)}

def fetch_threatfox(days=1, limit=20):
    """ThreatFox — requires abuse.ch Auth-Key"""
    try:
        payload = {"query": "get_iocs", "days": days}
        r = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers=AUTH_HEADERS,
            data=json.dumps(payload),
            timeout=15)
        r.raise_for_status()
        result = r.json()
        if result.get("query_status") != "ok":
            return {"source": "ThreatFox",
                    "error": f"API status: {result.get('query_status')}"}
        iocs = [e.get("ioc_value", "") for e in
                result.get("data", [])[:limit]
                if e.get("ioc_value")]
        return {"source": "ThreatFox", "iocs": iocs, "count": len(iocs)}
    except Exception as e:
        return {"source": "ThreatFox", "error": str(e)}

def hunt(feed="feodo", limit=10):
    print(f"\n[HUNT] Pulling IOCs from {feed}...")
    if feed == "feodo":       result = fetch_feodo_ips(limit)
    elif feed == "urlhaus":   result = fetch_urlhaus(limit)
    elif feed == "threatfox": result = fetch_threatfox(limit=limit)
    else: return []

    if "error" in result:
        print(f"  [ERROR] {result['error']}")
        return []

    iocs = result["iocs"]
    if iocs and isinstance(iocs[0], dict):
        iocs = [i.get("value", "") for i in iocs]
    print(f"  Pulled {result['count']} IOCs from {result['source']}")
    return iocs