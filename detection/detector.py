def analyze(domain):
    result = {
        "status": "good",
        "risk": 0,
        "dga": False,
        "ttl_issue": False
    }

    # simple heuristic rules
    if len(domain) > 25:
        result["risk"] += 1
        result["dga"] = True

    if any(char.isdigit() for char in domain):
        result["risk"] += 1

    if result["risk"] > 1:
        result["status"] = "suspicious"

    return result