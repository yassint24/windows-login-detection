import csv
from collections import Counter

LOG_FILE = "data/sample_logs.csv"

failed_logins = []

ip_counts = Counter(
    event["ip_address"] for event in failed_logins
)

print("\n=== FAILED LOGINS BY IP ===")

for ip, count in ip_counts.items():
    print(f"{ip}: {count} failed attempts")

with open(LOG_FILE, "r") as file:
    reader = csv.DictReader(file)

    for row in reader:
        if row["event_id"] == "4625":
            failed_logins.append(row)

print("=== WINDOWS LOGIN DETECTION ===")
print(f"Total failed logins: {len(failed_logins)}")

for event in failed_logins:
    print(
        f'ALERT: Failed login | '
        f'User: {event["username"]} | '
        f'IP: {event["ip_address"]} | '
        f'Time: {event["timestamp"]}'
    )
