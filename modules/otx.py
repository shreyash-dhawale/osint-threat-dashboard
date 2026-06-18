import requests, os
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.getenv("OTX_API_KEY")
BASE_URL = "https://otx.alienvault.com/api/v1/indicators"
HEADERS = {"X-OTX-API-KEY" : API_KEY}

def _get(url):
    r = requests.get(url, headers=HEADERS, timeout=15)
    r.raise_for_status()
    return r.json()

def check_ip(ip):
    g = _get(f"{BASE_URL}/IPv4/{ip}/general")
    return {
        "source" : "AlienVault OTX", "target" : ip, "type" : "ip",
        "country" : g.get("country", "N/A"),
        "pulse_count" : g.get("pulse_info", {}).get("count", 0),
        "asn" : g.get("asn", "N/A"),
        "reputation" : g.get("reputation", 0),
        "threat_tags":[p.get("name","") for p in g.get("pulse_info",{}).get("pulses",[])[:3]]
    }

def check_domain(domain):
    g = _get(f"{BASE_URL}/domain/{domain}/general")
    return {
        "source" : "AlienVault OTX", "target" : domain, "type" : "domain",
        "pulse_count" : g.get("pulse_info", {}).get("count", 0),
        "alexa_rank" : g.get("alexa", "N/A"),
        "threat_tags":[p.get("name","") for p in g.get("pulse_info",{}).get("pulses",[])[:3]]
    }

def check_hash(file_hash):
    g = _get(f"{BASE_URL}/file/{file_hash}/general")
    return {
        "source" : "AlienVault OTX", "target" : file_hash, "type" : "hash",
        "pulse_count" : g.get("pulse_info", {}).get("count", 0),
        "threat_tags":[p.get("name","") for p in g.get("pulse_info",{}).get("pulses",[])[:3]]
    }


def query(target, target_type):
    try:
        if target_type == "ip" : return check_ip(target)
        if target_type == "domain" : return check_domain(target)
        if target_type == "hash" : return check_hash(target)
    except Exception as e:
        return {
            "source" : "AlienVault OTX", 
            "error" : str(e)
        }