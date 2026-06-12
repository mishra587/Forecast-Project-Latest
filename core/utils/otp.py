import os
import secrets


import logging
import redis
import requests
from urllib.parse import quote
from django.conf import settings
from django.core.mail import send_mail

logger = logging.getLogger(__name__)

# Constants
OTP_TIMEOUT_SECONDS = 300  # 5 minutes
MAX_OTP_ATTEMPTS = 5
RATE_LIMIT_TIMEOUT = 900   # 15 minutes lockout if max attempts reached

class OTPManager:
    """
    Manages generation, secure storage (Redis), and validation of OTPs.
    """
    
    @staticmethod
    def _redis_client():
        """Returns a Redis client based on REDIS_URL env setting."""
        redis_url = getattr(settings, 'REDIS_URL', None) or os.getenv('REDIS_URL', 'redis://redis:6379/0')
        return redis.from_url(redis_url)
    
    @staticmethod
    def generate_otp() -> str:
        """Generates a secure 6-digit numeric OTP."""
        return str(secrets.randbelow(1000000)).zfill(6)
    
    @staticmethod
    def _get_cache_key(user_id: str, action: str) -> str:
        return f"otp_{action}_{user_id}"
    
    @staticmethod
    def _get_attempts_key(user_id: str, action: str) -> str:
        return f"otp_attempts_{action}_{user_id}"
    
    @classmethod
    def create_and_send_otp(cls, user_id: str, contact_info: str, action: str, delivery_type: str = "email") -> bool:
        """
        Creates an OTP, stores it in Redis, and sends an email or SMS.
        Enforces a rate limit if max attempts are exceeded.
        """
        r = cls._redis_client()
        attempts_key = cls._get_attempts_key(user_id, action)
        attempts = int(r.get(attempts_key) or 0)
        
        if attempts >= MAX_OTP_ATTEMPTS:
            logger.warning(f"OTP rate limit exceeded for {user_id} on {action}.")
            raise ValueError("Too many failed OTP attempts. Please try again after 15 minutes.")

        # Cooldown check
        cooldown_key = f"otp_cooldown_{action}_{user_id}"
        if r.get(cooldown_key):
            raise ValueError("Please wait 30 seconds before requesting another OTP.")

        # Max resends check
        resend_key = f"otp_resends_{action}_{user_id}"
        resends = int(r.get(resend_key) or 0)
        if resends >= 3:
            raise ValueError("Maximum OTP resend attempts reached. Please try again later.")

        # Generate and store OTP
        otp_code = cls.generate_otp()
        cache_key = cls._get_cache_key(user_id, action)
        r.set(cache_key, otp_code, ex=OTP_TIMEOUT_SECONDS)

        # Update cooldown and resend counts
        r.set(cooldown_key, "1", ex=30)
        r.set(resend_key, resends + 1, ex=RATE_LIMIT_TIMEOUT)
        if delivery_type == "sms":
            api_url = getattr(settings, 'SMS_API_URL', 'https://api.onex-aura.com/api/sms')
            api_key = getattr(settings, 'SMS_API_KEY', '')
            sender_id = getattr(settings, 'SMS_SENDER_ID', 'NTPCIT')
            template_id = getattr(settings, 'SMS_TEMPLATE_ID', '1307161579157706923')
            
            # Mask number for display in the SMS body (optional, but requested by IT sample)
            masked_mobile = contact_info
            if len(masked_mobile) >= 10:
                masked_mobile = masked_mobile[:3] + "****" + masked_mobile[-3:]

            msg = (
                f"Message from: NTPC-IT "
                f"Message To:{masked_mobile} "
                f"Message: OTP is {otp_code}. NTPC Ltd."
            )

            full_url = (
                f"{api_url}"
                f"?key={api_key}"
                f"&to={contact_info}"
                f"&from={sender_id}"
                f"&body={quote(msg)}"
                f"&templateid={template_id}"
            )

            try:
                response = requests.get(full_url, timeout=10)
                response.raise_for_status()
                
                # Parse JSON response to verify actual success
                data = response.json()
                desc = data.get("description", "").lower()
                
                # Check for known failure indicators
                failure_indicators = ["failure", "blacklist", "invalid template", "invalid mobile", "error"]
                if any(indicator in desc for indicator in failure_indicators):
                    logger.error(f"SMS Gateway rejected OTP for {user_id}: {desc}")
                    # Delete the OTP and cooldowns so the user can immediately retry with correct details
                    r.delete(cache_key)
                    r.delete(cooldown_key)
                    r.set(resend_key, resends)  # Revert resend count
                    raise ValueError(f"SMS Delivery Failed: {data.get('description', 'Unknown Error')}")
                    
                logger.info(f"SMS OTP sent successfully to {masked_mobile} for user {user_id}")
                return True
                
            except requests.RequestException as e:
                logger.error(f"SMS Gateway Network Error for {user_id}: {str(e)}")
                r.delete(cache_key)
                r.delete(cooldown_key)
                r.set(resend_key, resends)
                raise ValueError("SMS Service is temporarily unavailable. Please try again later.")

        # Send email
        subject = f"Your Verification OTP Code"
        if action == "PASSWORD_RESET":
            subject = "Super Admin Password Reset OTP"
        elif action == "PROFILE_UPDATE":
            subject = "Super Admin Profile Update OTP"
        
        message = (
            f"Hello,\n\n"
            f"Your OTP code is: {otp_code}\n\n"
            f"This code will expire in 5 minutes. Do not share this code with anyone.\n\n"
            f"Regards,\nNVVN System Admin"
        )
        
        try:
            send_mail(
                subject=subject,
                message=message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=[contact_info],
                fail_silently=False,
            )
            logger.info(f"OTP sent successfully to {contact_info} for {user_id} ({action})")
            return True
        except Exception as e:
            logger.error(f"Failed to send OTP email to {contact_info}: {str(e)}")
            # Cleanup OTP on failure
            r.delete(cache_key)
            raise Exception("Failed to send OTP email. Please verify SMTP configuration.")
    
    @classmethod
    def verify_otp(cls, user_id: str, action: str, provided_otp: str) -> bool:
        """
        Verifies the provided OTP against the cached OTP in Redis.
        Deletes the OTP from cache immediately upon successful verification.
        Tracks failed attempts and locks out if exceeded.
        """
        r = cls._redis_client()
        attempts_key = cls._get_attempts_key(user_id, action)
        attempts = int(r.get(attempts_key) or 0)
        
        if attempts >= MAX_OTP_ATTEMPTS:
            raise ValueError("Too many failed OTP attempts. Please request a new OTP later.")
        
        cache_key = cls._get_cache_key(user_id, action)
        stored_otp = r.get(cache_key)
        
        if not stored_otp:
            raise ValueError("OTP has expired or does not exist. Please request a new one.")
        
        stored_otp = stored_otp.decode()
        if stored_otp == provided_otp:
            # Success! Delete OTP and reset attempts.
            r.delete(cache_key)
            r.delete(attempts_key)
            return True
        else:
            # Increment failed attempts
            r.set(attempts_key, attempts + 1, ex=RATE_LIMIT_TIMEOUT)
            raise ValueError("Invalid OTP provided.")



