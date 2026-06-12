import os
import django
import sys
from unittest.mock import patch
import json

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
django.setup()

from accounts.services import AuthService, UserService
from accounts.models import User
from ninja.errors import HttpError

def test_sms_flow():
    # 1. Setup Test Users
    # Super Admin (already exists from previous steps, mobile: 9199336565)
    try:
        super_admin = User.objects.get(user_id='NVVN1234')
        super_admin.mobile_number = '9199336565' # Ensure it's correct
        super_admin.set_password('NVVN@Admin2024')
        super_admin.save()
    except User.DoesNotExist:
        print("Super admin not found.")
        return

    # Admin User
    admin, _ = User.objects.get_or_create(
        user_id='ADMIN_TEST', email='admin@test.com',
        defaults={'is_staff': True, 'is_superuser': False, 'mobile_number': '9199336565', 'is_active': True}
    )
    admin.set_password('Admin@1234')
    admin.save()

    # State User
    state_user, _ = User.objects.get_or_create(
        user_id='user_teststate', email='state@test.com',
        defaults={'is_staff': False, 'is_superuser': False, 'mobile_number': '9199336565', 'is_active': True}
    )
    state_user.set_password('State@1234')
    state_user.save()

    print("\n=== LIVE TEST: SUPER ADMIN LOGIN & JWT ===")
    try:
        resp = AuthService.login(super_admin.user_id, 'NVVN@Admin2024')
        print("Login Initialized. Temp Token:", resp.get('temp_token'))
        temp_token = resp.get('temp_token')
        
        # We need the OTP to verify. We will extract it from Redis for testing purposes.
        from core.utils.otp import OTPManager
        r = OTPManager._redis_client()
        cache_key = OTPManager._get_cache_key(super_admin.user_id, 'LOGIN')
        otp = r.get(cache_key)
        if otp:
            otp = otp.decode()
            print(f"Extracted OTP from Redis: {otp}")
            
            # Verify JWT Generation
            jwt_resp = AuthService.verify_login_otp(temp_token, otp)
            print("JWT Generated successfully for Super Admin!")
            print("Access Token present:", 'access_token' in jwt_resp)
        else:
            print("Failed to generate/store OTP for Super Admin.")
    except Exception as e:
        print("Super Admin test failed:", str(e))

    print("\n=== MOCK TEST: ADMIN LOGIN ===")
    class MockResponse:
        def __init__(self, json_data, status_code=200):
            self.json_data = json_data
            self.status_code = status_code
        def json(self):
            return self.json_data
        def raise_for_status(self):
            pass

    with patch('requests.get') as mock_get:
        mock_get.return_value = MockResponse({"status": 200, "description": "Success"})
        try:
            resp = AuthService.login(admin.user_id, 'Admin@1234')
            print("Admin Login Initialized Successfully.")
        except Exception as e:
            print("Admin login failed:", str(e))

    print("\n=== MOCK TEST: STATE USER LOGIN ===")
    with patch('requests.get') as mock_get:
        mock_get.return_value = MockResponse({"status": 200, "description": "Success"})
        try:
            resp = AuthService.login(state_user.user_id, 'State@1234')
            print("State User Login Initialized Successfully.")
            temp_token_state = resp.get('temp_token')
        except Exception as e:
            print("State User login failed:", str(e))

    print("\n=== TEST: INVALID OTP ===")
    try:
        AuthService.verify_login_otp(temp_token_state, '000000')
        print("FAIL: Expected 401 HttpError")
    except HttpError as e:
        print(f"PASS: Invalid OTP blocked (Error: {e})")

    print("\n=== TEST: OTP RESEND LIMIT & COOLDOWN ===")
    with patch('requests.get') as mock_get:
        mock_get.return_value = MockResponse({"status": 200, "description": "Success"})
        try:
            AuthService.resend_login_otp(temp_token_state)
            print("FAIL: Expected 429 HttpError (Cooldown)")
        except HttpError as e:
            print(f"PASS: Resend blocked by cooldown (Error: {e})")

    print("\n=== TEST: GATEWAY REJECTION PARSING ===")
    with patch('requests.get') as mock_get:
        mock_get.return_value = MockResponse({"status": 900103, "description": "BlackList Number"})
        try:
            AuthService.resend_login_otp(temp_token_state) # Assuming cooldown bypassed (wait, cooldown is active, let's bypass it in redis)
            pass
        except HttpError as e:
            pass # this might be the cooldown error
            
        # Clear cooldown
        from core.utils.otp import OTPManager
        r = OTPManager._redis_client()
        r.delete(f"otp_cooldown_LOGIN_{state_user.user_id}")
        
        try:
            AuthService.resend_login_otp(temp_token_state)
            print("FAIL: Expected exception for BlackList")
        except HttpError as e:
            print(f"PASS: Gateway rejection parsed and raised: {e}")

if __name__ == '__main__':
    test_sms_flow()
