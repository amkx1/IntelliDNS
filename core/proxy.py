import socket
from detection.detector import analyze
from trust.trust import update_trust

PORT = 53  # run as admin if needed


# 🔹 Extract domain from DNS query
def extract_domain(data):
    domain = ""
    i = 12
    length = data[i]

    while length != 0:
        domain += data[i + 1:i + 1 + length].decode(errors="ignore") + "."
        i += length + 1
        length = data[i]

    return domain[:-1]


# 🔹 Clean domain
def clean_domain(domain):
    if ".gitam.edu" in domain:
        domain = domain.split(".gitam.edu")[0]
    return domain


# 🔹 Resolve using system DNS
def resolve_domain(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception as e:
        print(f"⚠️ DNS Error: {e}")
        return None


# 🔹 Start server
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", PORT))

print(f"🚀 DNS Zero-Trust Proxy Running on port {PORT}...")

while True:
    try:
        data, addr = sock.recvfrom(512)

        domain = extract_domain(data)
        domain = clean_domain(domain)

        if "in-addr.arpa" in domain:
            continue

        print(f"\n📡 Query: {domain}")

        ip = resolve_domain(domain)

        responses = []
        if ip:
            responses.append({"resolver": "system", "ip": ip})

        print("🌐 Responses:", responses)

        # 🔹 Detection
        detection_result = analyze(domain)
        print("🔍 Detection:", detection_result)

        # 🔹 Safety check
        if isinstance(detection_result, dict):
            is_malicious = detection_result.get("status") != "good"
        else:
            print("⚠️ Detector error — fallback safe")
            is_malicious = False

        # 🔹 Trust update
        trust_score = update_trust(domain, is_malicious)
        print("🧠 Trust Score:", trust_score)

        # 🔹 Blocking
        if is_malicious:
            print("🚫 BLOCKED:", domain)
            continue

        # 🔹 Send dummy response (for demo)
        sock.sendto(data, addr)

    except Exception as e:
        print("❌ Error:", e)