import re
from collections import Counter

# Store suspicious IPs
failed_ips = []
errors = 0
warnings = 0

# Open and read the sample log file
with open("sample.log", "r") as file:
    for line in file:
        if "Failed password" in line:
            ip_match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
            if ip_match:
                failed_ips.append(ip_match.group(1))
        elif "ERROR" in line:
            errors += 1
        elif "WARNING" in line:
            warnings += 1

# Print results
print("\n🔎 Log Analysis Report")
print("---------------------")
print(f"Total Errors: {errors}")
print(f"Total Warnings: {warnings}\n")

print("Top Suspicious IPs:")
for ip, count in Counter(failed_ips).most_common():
    print(f"{ip} -> {count} failed attempts")
