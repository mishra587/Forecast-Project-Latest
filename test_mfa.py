import os
import django
import sys

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
django.setup()

from accounts.services import AuthService
from accounts.models import User
from ninja.errors import HttpError

def test_mfa_flow():
    # Setup test user
    user, created = User.objects.get_or_create(
        user_id='test_mfa_user', 
        email='testmfa@example.com',
        defaults={'is_active': True, 'mobile_number': '9876543210'}
    )
    if not created:
        user.mobile_number = '9876543210'
        user.save()
    user.set_password('Test@1234')
    user.save()

    print("--- Test 1: Invalid Password ---")
    try:
        AuthService.login('test_mfa_user', 'WrongPass')
        print("FAIL: Expected HttpError 401")
    except HttpError as e:
        print("PASS:", e)

    print("\n--- Test 2: Valid Login Initiate ---")
    try:
        resp = AuthService.login('test_mfa_user', 'Test@1234')
        print("Response:", resp)
        assert resp.get('requires_otp') is True
        temp_token = resp.get('temp_token')
        print("PASS: Temp token received.")
    except Exception as e:
        print("FAIL:", e)
        return

    print("\n--- Test 3: Resend OTP (Before Cooldown) ---")
    try:
        AuthService.resend_login_otp(temp_token)
        print("FAIL: Expected HttpError 429")
    except HttpError as e:
        print("PASS:", e)

    from core.utils.otp import OTPManager
    r = OTPManager._redis_client()
    cache_key = OTPManager._get_cache_key('test_mfa_user', 'LOGIN')
    otp = r.get(cache_key)
    if otp:
        otp = otp.decode()
        print(f"\nExtracted OTP from Redis: {otp}")
    else:
        print("FAIL: OTP not found in Redis!")
        return

    print("\n--- Test 4: Verify OTP (Invalid) ---")
    try:
        AuthService.verify_login_otp(temp_token, '000000')
        print("FAIL: Expected HttpError 401")
    except HttpError as e:
        print("PASS:", e)

    print("\n--- Test 5: Verify OTP (Valid) ---")
    try:
        resp = AuthService.verify_login_otp(temp_token, otp)
        print("PASS: Tokens generated successfully.")
        print("Access Token:", resp.get('access_token')[:20], "...")
    except Exception as e:
        print("FAIL:", e)

    print("\n--- Test 6: Verify Missing Mobile Number ---")
    user.mobile_number = ''
    user.save()
    try:
        AuthService.login('test_mfa_user', 'Test@1234')
        print("FAIL: Expected HttpError 403")
    except HttpError as e:
        print("PASS:", e)

    print("\nALL TESTS COMPLETED.")

if __name__ == '__main__':
    test_mfa_flow()
