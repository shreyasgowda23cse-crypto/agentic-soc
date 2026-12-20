
import json
import urllib.request
import urllib.error
import getpass

BASE_URL = "http://127.0.0.1:8000"
API_KEY_HEADER = "X-API-Key"

def test_endpoint(path):
    url = BASE_URL + path

    request = urllib.request.Request(
        url,
        headers={
            API_KEY_HEADER: API_KEY,
            "Accept": "application/json"
        },
        method="GET"
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            status = response.status
            body = response.read().decode("utf-8")

            print(f"\nEndpoint: {path}")
            print(f"HTTP Status: {status}")

            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    print("Response keys:", list(data.keys()))
                elif isinstance(data, list):
                    print("Records returned:", len(data))
                else:
                    print("Response received successfully")
            except json.JSONDecodeError:
                print("Response received (non-JSON)")

            print("RESULT:", "PASS" if status == 200 else "FAIL")
            return status == 200

    except urllib.error.HTTPError as error:
        print(f"\nEndpoint: {path}")
        print(f"HTTP Status: {error.code}")
        print("RESULT: FAIL")
        return False

    except Exception as error:
        print(f"\nEndpoint: {path}")
        print("ERROR:", type(error).__name__)
        print("RESULT: FAIL")
        return False


API_KEY = input("Enter your SOC API key: ")

if not API_KEY.strip():
    raise SystemExit("API key cannot be empty.")

print("\n=== SOC API REGRESSION TESTS ===")

endpoints = [
    "/alerts",
    "/cases",
    "/storage/health"
]

results = [test_endpoint(path) for path in endpoints]

print("\n=== FINAL SUMMARY ===")
print(f"Passed: {sum(results)}/{len(results)}")
print("Overall:", "PASS" if all(results) else "FAIL")
