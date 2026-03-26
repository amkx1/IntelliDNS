from trust.trust import update_trust, get_trust, apply_decay

# Simulate normal domain
print("Testing GOOD response...")
result_good = {"status": "good"}
score = update_trust("example.com", result_good)
print("example.com trust:", score)

# Simulate attack (DNS mismatch)
print("\nTesting MISMATCH attack...")
result_bad = {"status": "mismatch"}
score = update_trust("example.com", result_bad)
print("example.com trust after attack:", score)

# Simulate suspicious domain (DGA)
print("\nTesting suspicious domain...")
result_dga = {"status": "good", "dga": True}
score = update_trust("randomabcxyz123.com", result_dga)
print("randomabcxyz123.com trust:", score)

# Check trust values
print("\nFetching trust values...")
print("example.com:", get_trust("example.com"))
print("randomabcxyz123.com:", get_trust("randomabcxyz123.com"))

# Apply decay
print("\nApplying decay...")
apply_decay()
print("example.com after decay:", get_trust("example.com"))