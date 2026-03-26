# detection/detector.py

def analyze(domain, responses):
    result = {
        "status": "good",
        "risk": 0,
        "dga": False,
        "ttl_issue": False
    }

    # 🔴 1. DNS Mismatch (Poisoning detection)
    ips = [r["ip"] for r in responses]
    if len(set(ips)) > 1:
        result["status"] = "mismatch"
        result["risk"] = 80

    # 🟡 2. DGA Detection (random-looking domain)
    if len(domain) > 15:
        result["dga"] = True

    return result