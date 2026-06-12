import os
import django
os.environ['DJANGO_SETTINGS_MODULE'] = 'config.settings'
django.setup()

from accounts.models import User
from accounts.services import AuthService
from core.utils.otp import OTPManager

USER_ID = 'NVVN1234'
ACTION  = 'PROFILE_UPDATE'

r = OTPManager._redis_client()

# Step 1: Clear stale keys
stale_keys = [
    OTPManager._get_cache_key(USER_ID, ACTION),
    f'otp_cooldown_{ACTION}_{USER_ID}',
    f'otp_resends_{ACTION}_{USER_ID}',
    f'otp_attempts_{ACTION}_{USER_ID}',
]
for k in stale_keys:
    r.delete(k)
print('[SETUP] Stale keys cleared.')

# Step 2: Simulate send-otp
user = User.objects.get(user_id=USER_ID)
print(f'[STEP 1] Calling AuthService.send_otp for action={ACTION}')
try:
    AuthService.send_otp(user, ACTION)
    print('[STEP 1] send_otp completed without exception.')
except Exception as e:
    print(f'[STEP 1] send_otp RAISED: {type(e).__name__}: {e}')

# Step 3: Inspect Redis after send-otp
cache_key = OTPManager._get_cache_key(USER_ID, ACTION)
print(f'\n[STEP 2] Redis key: "{cache_key}"')
stored = r.get(cache_key)
ttl    = r.ttl(cache_key)

if stored:
    otp_in_redis = stored.decode()
    print(f'[STEP 2] Redis GET = "{otp_in_redis}"')
    print(f'[STEP 2] Redis TTL = {ttl} seconds')
else:
    otp_in_redis = None
    print('[STEP 2] Redis GET = (nil) — KEY DOES NOT EXIST')
    print(f'[STEP 2] Redis TTL = {ttl}')

# Step 4: Call verify_otp exactly as update-profile does
if otp_in_redis:
    print(f'\n[STEP 3] Calling OTPManager.verify_otp(user_id="{USER_ID}", action="{ACTION}", otp="{otp_in_redis}")')
    try:
        result = OTPManager.verify_otp(USER_ID, ACTION, otp_in_redis)
        print(f'[STEP 3] verify_otp returned: {result}')
    except ValueError as e:
        print(f'[STEP 3] verify_otp RAISED ValueError: {e}')
    except Exception as e:
        print(f'[STEP 3] verify_otp RAISED {type(e).__name__}: {e}')

    # Step 5: Check Redis after verify_otp
    stored_after = r.get(cache_key)
    ttl_after    = r.ttl(cache_key)
    if stored_after:
        val_str = stored_after.decode()
        print(f'[STEP 4] After verify_otp — key STILL EXISTS, value="{val_str}", TTL={ttl_after}')
    else:
        print(f'[STEP 4] After verify_otp — key was DELETED (TTL={ttl_after})')
else:
    print('[STEP 3] SKIPPED — No OTP in Redis to verify.')

# Step 6: Dump all related keys
print('\n[STEP 5] All related Redis keys:')
for k in stale_keys:
    v = r.get(k)
    t = r.ttl(k)
    v_str = v.decode() if v else '(nil)'
    print(f'  {k}  =>  value={v_str}  ttl={t}')
