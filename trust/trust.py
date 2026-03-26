# trust/trust.py

import json
import os

DATA_FILE = "data/trust.json"


# 🔹 STEP 1 — LOAD DATA
def load_data():
    if not os.path.exists(DATA_FILE):
        return {}
    with open(DATA_FILE, "r") as f:
        return json.load(f)


# 🔹 STEP 2 — SAVE DATA
def save_data(data):
    with open(DATA_FILE, "w") as f:
        json.dump(data, f, indent=4)


# 🔥 STEP 5 — UPDATE TRUST (MAIN FUNCTION)
def update_trust(domain, detection_result):
    data = load_data()

    if domain not in data:
        data[domain] = {
            "trust": 50,
            "history": []
        }

    trust = data[domain]["trust"]

    # Apply rules
    if detection_result["status"] == "good":
        trust += 2
    elif detection_result["status"] == "mismatch":
        trust -= 15

    if detection_result.get("dga", False):
        trust -= 10

    if detection_result.get("ttl_issue", False):
        trust -= 5

    # Clamp value
    trust = max(0, min(100, trust))

    # Save updates
    data[domain]["trust"] = trust
    data[domain]["history"].append(detection_result["status"])

    save_data(data)

    return trust


# 🔥 STEP 6 — APPLY DECAY
def apply_decay():
    data = load_data()

    for domain in data:
        data[domain]["trust"] -= 1
        if data[domain]["trust"] < 0:
            data[domain]["trust"] = 0

    save_data(data)


# 🔥 STEP 7 — GET TRUST
def get_trust(domain):
    data = load_data()

    if domain in data:
        return data[domain]["trust"]
    else:
        return 50


# 🔥 BONUS — CLASSIFICATION (VERY USEFUL)
"""def classify_trust(score):
    if score > 80:
        return "SAFE"
    elif score > 50:
        return "NORMAL"
    elif score > 30:
        return "SUSPICIOUS"
    else:
        return "DANGEROUS"  """