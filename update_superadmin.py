import os
import django
import sys

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
django.setup()

from accounts.models import User
from accounts.services import AuthService

def update_and_verify():
    # 1. Get Super Admin User
    try:
        super_admin = User.objects.get(user_id='NVVN1234', is_superuser=True)
        print(f"Found Super Admin: {super_admin.user_id} - {super_admin.email}")
    except User.DoesNotExist:
        print("Super Admin NVVN1234 not found.")
        sys.exit(1)
        
    # 2. Update Mobile Number
    super_admin.mobile_number = '9199336565'
    super_admin.save()
    print(f"Mobile number successfully updated to {super_admin.mobile_number} for user {super_admin.user_id}")
    
    # 3. Verify Login Flow
    print("\n--- Verifying Login Flow ---")
    password = 'NVVN@Admin2024'  # from .env.dev
    try:
        resp = AuthService.login(super_admin.user_id, password)
        print("Login Output:")
        print(resp)
        if resp.get('requires_otp'):
            print("SUCCESS: Login flow proceeded to OTP generation instead of throwing an error.")
        else:
            print("WARNING: Did not require OTP, returned:", resp)
    except Exception as e:
        print("ERROR:", str(e))

if __name__ == '__main__':
    update_and_verify()
