import json
import os

TRUST_FILE = os.path.join("data", "trust.json")


def load_trust():
    if not os.path.exists(TRUST_FILE):
        return {}

    try:
        with open(TRUST_FILE, "r") as f:
            return json.load(f)
    except:
        return {}


def save_trust(data):
    with open(TRUST_FILE, "w") as f:
        json.dump(data, f, indent=4)

def update_trust(domain, is_malicious):
    data = load_trust()

    score = data.get(domain, 50)

    # 🔥 SAFETY FIX
    if not isinstance(score, (int, float)):
        score = 50

    if is_malicious:
        score -= 10
    else:
        score += 2

    score = max(0, min(100, score))

    data[domain] = score
    save_trust(data)

    return score