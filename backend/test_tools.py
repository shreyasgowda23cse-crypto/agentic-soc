
from backend.tools import (
    search_user_events,
    search_ip_events,
    get_event_evidence,
    get_alert_details
)


def run_tests():
    print("\n========== SOC TOOL TESTS ==========\n")

    # Test 1: Search for an existing user
    print("1. Testing user event search")
    users = search_user_events("admin", limit=10)
    print(users)

    # Test 2: Search for an IP address
    print("\n2. Testing IP event search")
    ip_result = search_ip_events("192.168.1.10", limit=10)
    print(ip_result)

    # Test 3: Retrieve evidence using a real event ID
    print("\n3. Testing event evidence")

    if ip_result.get("events"):
        event_id = ip_result["events"][0]["event"]["event_id"]
        evidence = get_event_evidence(event_id)
        print(evidence)

    # Test 4: Find an actual alert
    print("\n4. Testing alert details")

    found_alert = False

    if ip_result.get("events"):
        for record in ip_result["events"]:
            event_id = record["event"]["event_id"]
            result = get_alert_details(event_id)

            if result.get("success"):
                print(result)
                found_alert = True
                break

    if not found_alert:
        print("No alert found in the first 10 IP results.")

    print("\n========== TESTS COMPLETED ==========")


if __name__ == "__main__":
    run_tests()
