import re

def detect_type(target):
    target = target.strip()
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    if re.match(ip_pattern, target):
        parts = target.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            return 'ip'
    if re.match(r'^[a-fA-F0-9]{32}$', target): return "hash"
    if re.match(r'^[a-fA-F0-9]{40}$', target): return "hash"
    if re.match(r'^[a-fA-F0-9]{64}$', target): return "hash"
    domain_pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    if re.match(domain_pattern, target):
        return 'domain'
    return 'unknown'