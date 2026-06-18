import requests, os
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.getenv("VT_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey" : API_KEY}

def _parse_stats(data):
    stats = data.get("last_analysis_stats", {})
    total = sum(stats.values())
    return {
        "malicious" : stats.get("malicious", 0),
        "suspicious" : stats.get("suspicious", 0),
        "total-engines" : total,
        "clean" : stats.get("undetected", 0),
    }


def check_ip(ip):
    r = requests.get(f"{BASE_URL}/ip_addresses/{ip}", headers=HEADERS, timeout=15)
    r.raise_for_status()
    attr = r.json()["data"]["attributes"]
    return {
        "source" : "VirusTotal", "target" : ip, "type" : "ip",
        "country" : attr.get("country", "N/A"),
        "owner" : attr.get("as_owner", "N/A"),
        "reputation" : attr.get("reputation", 0),
        **_parse_stats(attr)
    }


def check_domain(domain):
    r = requests.get(f"{BASE_URL}/domains/{domain}", headers=HEADERS, timeout=15)
    r.raise_for_status()
    attr = r.json()["data"]["attributes"]
    return {
        "source" : "VirusTotal", "target" : domain, "type" : "domain",
        "registrar" : attr.get("registrar", "N/A"),
        "reputation" : attr.get("reputation", 0),
        "categories" : list(attr.get("categories", {}).values())[:3],
        **_parse_stats(attr)
    }

def check_hash(file_hash):
    r = requests.get(f"{BASE_URL}/files/{file_hash}", headers=HEADERS, timeout=15)
    r.raise_for_status()
    attr = r.json()["data"]["attributes"]
    return {
        "source" : "VirusTotal", "target" : file_hash, "type" : "hash",
        "file_type" : attr.get("type_description", "N/A"),
        "file_name" : attr.get("meaningful_name", "N/A"),
        "threat_level" : attr.get("popular_threat_classification", {}).get("suggested_threat_label", "N/A"),
        **_parse_stats(attr)
    }

def query(target, target_type):
    try:
        if target_type == "ip" : return check_ip(target)
        if target_type == "domain": return check_domain(target)
        if target_type == "hash" : return check_hash(target)
    except Exception as e:
        return {
            "source" : "VirusTotal", 
            "error" : str(e)
        }