import requests, os
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.getenv("SHODAN_API_KEY")
BASE_URL = "https://api.shodan.io"

def check_ip(ip):
    try:  
        r = requests.get(f"{BASE_URL}/shodan/host/{ip}", params={"key": API_KEY}, timeout=15)
        if r.status_code == 404:
            return { 
                "source" : "Shodan", "target": ip, "type": "ip",
                "note" : "No data found for this IP"
            }
        r.raise_for_status()
        d = r.json()
        return {
            "source" : "Shodan", "target" : ip, "type" : "ip",
            "org" : d.get("org", "N/A"),
            "os" : d.get("os", "N/A"),
            "open_ports" : d.get("ports", []),
            "country" : d.get("country_name", "N/A"),
            "hostnames" : d.get("hostnames", [])[:3],
            "tags" : d.get("tags", []),
            "vulns": list(d.get("vulns", {}).keys())[:5]
        }
    except Exception as e:
        return {
            "source" : "Shodan",
            "error" : str(e)
        }
    

def query(target, target_type):
    if target_type == "ip": return check_ip(target)
    return {
        "source" : "Shodan",
        "note" : "Shodan only supports IP lookups"
    }