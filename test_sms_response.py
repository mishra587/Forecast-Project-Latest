import requests
from urllib.parse import quote

def test_gateway():
    base_url = "https://api.onex-aura.com/api/sms"
    api_key = "0f8AbyKW"
    sender_id = "NTPCIT"
    template_id = "1307161579157706923"
    mobile_number = "919999999999"

    msg = quote("Message from: NTPC-IT Message To:9199****9999 Message: OTP is 123456. NTPC Ltd.")
    
    print("--- Test 1: Valid Credentials (Dummy Number) ---")
    api_url = f"{base_url}?key={api_key}&to={mobile_number}&from={sender_id}&body={msg}&templateid={template_id}"
    try:
        response = requests.get(api_url)
        print(f"Status Code: {response.status_code}")
        print(f"Response Body: {response.text}")
    except Exception as e:
        print(f"Error: {e}")

    print("\n--- Test 2: Invalid API Key ---")
    invalid_url = f"{base_url}?key=INVALID&to={mobile_number}&from={sender_id}&body={msg}&templateid={template_id}"
    try:
        response = requests.get(invalid_url)
        print(f"Status Code: {response.status_code}")
        print(f"Response Body: {response.text}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == '__main__':
    test_gateway()
