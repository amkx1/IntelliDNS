# core/proxy.py

import socket
from detection.detector import analyze
from trust.trust import update_trust

# Public DNS servers
DNS_SERVERS = ["8.8.8.8", "1.1.1.1"]


# 🔹 Send DNS request to upstream server
def query_dns(data, server):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    sock.sendto(data, (server, 53))
    response, _ = sock.recvfrom(512)
    sock.close()
    return response


# 🔹 Extract domain from DNS query
def extract_domain(data):
    domain = ""
    i = 12  # DNS header is 12 bytes
    length = data[i]

    while length != 0:
        domain += data[i+1:i+1+length].decode(errors="ignore") + "."
        i += length + 1
        length = data[i]

    return domain[:-1]  # remove last dot


# 🔹 Extract IP from DNS response (basic method)
def extract_ip(response):
    try:
        return ".".join(str(b) for b in response[-4:])
    except:
        return "0.0.0.0"


# 🔥 START DNS SERVER
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 53))

print("🚀 DNS Zero-Trust Proxy Running on port 53...")

while True:
    try:
        data, addr = sock.recvfrom(512)

        # 🔹 Get domain
        domain = extract_domain(data)
        print(f"\n📡 Query: {domain}")

        responses = []

        # 🔹 Query multiple DNS servers
        for server in DNS_SERVERS:
            try:
                resp = query_dns(data, server)
                ip = extract_ip(resp)

                responses.append({
                    "resolver": server,
                    "ip": ip
                })

            except Exception as e:
                print(f"⚠️ Error querying {server}: {e}")

        print("🌐 Responses:", responses)

        # 🔹 Run detection (Person 2)
        detection_result = analyze(domain, responses)
        print("🔍 Detection:", detection_result)

        # 🔹 Update trust (Person 3 — YOUR PART)
        trust_score = update_trust(domain, detection_result)
        print("🧠 Trust Score:", trust_score)

        # 🔹 Send response back (choose first valid)
        if responses:
            final_response = query_dns(data, DNS_SERVERS[0])
            sock.sendto(final_response, addr)

    except Exception as e:
        print("❌ Error:", e)