from datetime import timedelta
from typing import List, Optional, Dict, Any
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.contrib.auth import authenticate
from ninja.errors import HttpError
from django.db import IntegrityError
from .models import User
from power.models.state import State
from .utils.jwt_helper import create_access_token, create_refresh_token, verify_token
from core.utils.validators import (
    validate_user_id, validate_admin_user_id, validate_state_user_id,
    validate_admin_password, validate_password_strength, validate_state_password
)


class UserService:
    @staticmethod
    def create_user(data: Dict[str, Any]) -> User:
        user_id = data.get('user_id')
        if user_id and User.objects.filter(user_id__iexact=user_id).exists():
            raise HttpError(400, f"User with ID {user_id} already exists")

        email = data.get('email')
        if email and User.objects.filter(email__iexact=email).exists():
            raise HttpError(400, f"User with email {email} already exists")

        password = data.pop('password', None)
        # Set default expiry if not provided or None
        if not data.get('access_expiry_date'):
            data.pop('access_expiry_date', None)  # Remove if it was None
            data['access_expiry_date'] = timezone.now() + timedelta(days=7)

        state_ids = data.pop('state_ids', [])
        user_id = data.pop('user_id')
        email = data.pop('email')
        
        firstname = data.pop('firstname', None) or data.pop('first_name', None) or ''
        lastname = data.pop('lastname', None) or data.pop('last_name', None) or ''
            
        try:
            user = User(
                user_id=user_id, 
                email=email, 
                **data
            )
            user.first_name = firstname
            user.last_name = lastname
            
            if password:
                user.set_password(password)
            user.save()
            
            if state_ids:
                states = State.objects.filter(id__in=state_ids)
                user.states.set(states)
        except IntegrityError as e:
            if "user_id" in str(e).lower():
                raise HttpError(400, f"User with ID {user_id} already exists")
            if "email" in str(e).lower():
                raise HttpError(400, f"User with email {email} already exists")
            raise HttpError(400, f"Database error: {str(e)}")
            
        return user

    @staticmethod
    def update_user(user_id: int, data: Dict[str, Any]) -> User:
        user = get_object_or_404(User, id=user_id)
        
        # Super Admin Restrictions
        if user.is_superuser:
            if 'is_superuser' in data and data['is_superuser'] != user.is_superuser:
                raise HttpError(403, "Cannot modify is_superuser status of a Super Admin.")
            if 'is_staff' in data and data['is_staff'] != user.is_staff:
                raise HttpError(403, "Cannot modify is_staff status of a Super Admin.")
            if 'access_expiry_date' in data:
                raise HttpError(403, "Cannot modify access_expiry_date of a Super Admin.")
            # Also prevent manual email/mobile update without OTP via this endpoint
            if 'email' in data and data['email'] != user.email:
                raise HttpError(403, "Super Admin email can only be updated via OTP verification.")
            if 'mobile_number' in data and data['mobile_number'] != user.mobile_number:
                raise HttpError(403, "Super Admin mobile number can only be updated via OTP verification.")

        # Determine target user roles for validation
        is_su = data.get('is_superuser', user.is_superuser)
        is_st = data.get('is_staff', user.is_staff)

        # Validate User ID if being updated
        new_uid = data.get('user_id')
        if new_uid is not None:
            try:
                if is_su:
                    validate_user_id(new_uid)
                elif is_st:
                    validate_admin_user_id(new_uid)
                else:
                    validate_state_user_id(new_uid)
            except ValueError as e:
                raise HttpError(422, str(e))
                
            if new_uid != user.user_id and User.objects.filter(user_id__iexact=new_uid).exists():
                raise HttpError(400, f"User with ID {new_uid} already exists")

        # Validate email if being updated
        email = data.get('email')
        if email and email != user.email and User.objects.filter(email__iexact=email).exists():
            raise HttpError(400, f"User with email {email} already exists")

        # Validate Password if being updated
        password = data.pop('password', None)
        if password is not None:
            try:
                if is_su:
                    if len(password) < 6:
                        raise ValueError("Super Admin password must be at least 6 characters")
                elif is_st:
                    validate_admin_password(password)
                else:
                    validate_state_password(password)
            except ValueError as e:
                raise HttpError(422, str(e))
            user.set_password(password)

        state_ids = data.pop('state_ids', None)
        if state_ids is not None:
            states = State.objects.filter(id__in=state_ids)
            user.states.set(states)
            
        # Map firstname/lastname to Django's first_name/last_name
        if 'firstname' in data:
            data['first_name'] = data.pop('firstname')
        if 'lastname' in data:
            data['last_name'] = data.pop('lastname')

        for attr, value in data.items():
            setattr(user, attr, value)
            
        user.save()
        return user

    @staticmethod
    def delete_user(user_id: int) -> None:
        user = get_object_or_404(User, id=user_id)
        user.is_active = False
        user.save()

    @staticmethod
    def extend_expiry(user_id: str, days: int = 7) -> User:
        user = get_object_or_404(User, user_id=user_id)
        user.extend_expiry(days)
        return user

    @staticmethod
    def get_user_by_id(user_id: int) -> User:
        return get_object_or_404(User, id=user_id)

    @staticmethod
    def list_users(filters: Optional[dict] = None) -> List[User]:
        queryset = User.objects.all()
        if filters:
            queryset = queryset.filter(**filters)
        return list(queryset)

    @staticmethod
    def super_admin_password_reset(user: User, data: Dict[str, Any]) -> None:
        from core.utils.otp import OTPManager
        
        current_password = data.get('current_password')
        new_password = data.get('new_password')
        otp = data.get('otp')

        if not user.check_password(current_password):
            raise HttpError(400, "Current password is incorrect.")

        try:
            OTPManager.verify_otp(user.user_id, "PASSWORD_RESET", otp)
        except ValueError as e:
            raise HttpError(400, str(e))

        user.set_password(new_password)
        user.save()

    @staticmethod
    def super_admin_update_profile(user: User, data: Dict[str, Any]) -> User:
        from core.utils.otp import OTPManager
        from core.utils.validators import validate_user_id

        # Extract optional fields
        name = data.get('name')
        email = data.get('email')
        mobile_number = data.get('mobile_number')
        new_user_id = data.get('user_id')
        password = data.get('password')
        otp = data.get('otp')

        # Verify OTP (mandatory)
        try:
            OTPManager.verify_otp(user.user_id, "PROFILE_UPDATE", otp)
        except ValueError as e:
            raise HttpError(400, str(e))

        # Update email if provided and not empty
        if email is not None and email.strip() != "":
            if email != user.email and User.objects.filter(email__iexact=email).exists():
                raise HttpError(400, f"User with email {email} already exists.")
            user.email = email

        # Update mobile_number if provided (allow empty string to clear?)
        if mobile_number is not None:
            # Treat empty string as no change per requirements
            if mobile_number.strip() != "":
                user.mobile_number = mobile_number

        # Update name if provided
        if name is not None and name.strip() != "":
            parts = name.strip().split(' ', 1)
            user.first_name = parts[0]
            user.last_name = parts[1] if len(parts) > 1 else ''

        # Update user_id if provided
        if new_user_id is not None and new_user_id.strip() != "":
            new_user_id = new_user_id.strip()
            # Validate format
            try:
                validate_user_id(new_user_id)
            except ValueError as e:
                raise HttpError(422, str(e))
            # Check uniqueness
            if new_user_id.lower() != user.user_id.lower() and User.objects.filter(user_id__iexact=new_user_id).exists():
                raise HttpError(400, f"User with ID {new_user_id} already exists.")
            user.user_id = new_user_id

        # Update password if provided
        if password is not None and password.strip() != "":
            if len(password) < 6:
                raise HttpError(422, "Super Admin password must be at least 6 characters long")
            user.set_password(password)

        user.save()
        return user

import uuid

class AuthService:
    @staticmethod
    def send_otp(user: User, action: str) -> None:
        from core.utils.otp import OTPManager
        try:
            OTPManager.create_and_send_otp(user.user_id, user.email, action)
        except ValueError as e:
            raise HttpError(429, str(e))
        except Exception as e:
            raise HttpError(500, str(e))

    @staticmethod
    def login(user_id, password, request=None) -> Dict[str, Any]:
        # Pre-check for lockout & active status
        try:
            temp_user = User.objects.get(user_id=user_id)
            if not temp_user.is_active:
                raise HttpError(403, "User account is inactive. Please contact administrator.")
            if temp_user.failed_login_attempts >= 5 and not temp_user.is_superuser:
                # Optionally check if some time has passed to reset
                raise HttpError(403, "Account blocked due to multiple failed login attempts. Please contact admin.")
        except User.DoesNotExist:
            temp_user = None

        user = authenticate(user_id=user_id, password=password)
        
        if not user:
            if temp_user:
                temp_user.failed_login_attempts += 1
                temp_user.last_failed_login = timezone.now()
                if temp_user.failed_login_attempts >= 5 and not temp_user.is_superuser:
                    temp_user.is_active = False
                temp_user.save()
            raise HttpError(401, "Invalid credentials")
        
        if not user.is_active:
            raise HttpError(403, "User account is inactive. Please contact administrator.")
            
        if not user.is_access_valid and not user.is_staff:
            raise HttpError(403, "Access expired. Please contact admin.")

        # Reset failed attempts on success
        user.failed_login_attempts = 0
        user.last_failed_login = None
        user.save()

        # Enforce mobile number constraint for MFA
        if not user.mobile_number:
            raise HttpError(403, "Mobile number is not registered. Please contact administrator to update your profile.")

        from core.utils.otp import OTPManager
        
        # Generate temp token and store user mapping
        temp_token = str(uuid.uuid4())
        r = OTPManager._redis_client()
        r.set(f"temp_login_{temp_token}", user.user_id, ex=300)

        # Trigger OTP
        try:
            OTPManager.create_and_send_otp(user.user_id, user.mobile_number, action="LOGIN", delivery_type="sms")
        except ValueError as e:
            raise HttpError(429, str(e))

        masked_mobile = user.mobile_number[-4:] if len(user.mobile_number) >= 4 else "****"
        return {
            "requires_otp": True,
            "temp_token": temp_token,
            "message": f"OTP sent to your registered mobile number ending in ******{masked_mobile}"
        }

    @staticmethod
    def verify_login_otp(temp_token: str, otp: str, request=None) -> Dict[str, Any]:
        from core.utils.otp import OTPManager
        r = OTPManager._redis_client()
        
        user_id_bytes = r.get(f"temp_login_{temp_token}")
        if not user_id_bytes:
            raise HttpError(401, "Login session expired or invalid. Please login again.")
        user_id_str = user_id_bytes.decode()

        try:
            OTPManager.verify_otp(user_id_str, "LOGIN", otp)
        except ValueError as e:
            raise HttpError(401, str(e))

        # OTP verified successfully, remove temp token
        r.delete(f"temp_login_{temp_token}")

        user = User.objects.get(user_id=user_id_str)
        session_id = str(uuid.uuid4())
        
        # Log login activity now that MFA is passed
        AuthService.log_activity(
            user=user,
            action='LOGIN',
            session_id=session_id,
            request=request
        )

        tokens = AuthService._generate_tokens(user, session_id)
        tokens['session_id'] = session_id
        return tokens

    @staticmethod
    def resend_login_otp(temp_token: str) -> None:
        from core.utils.otp import OTPManager
        r = OTPManager._redis_client()
        
        user_id_bytes = r.get(f"temp_login_{temp_token}")
        if not user_id_bytes:
            raise HttpError(401, "Login session expired or invalid. Please login again.")
        user_id_str = user_id_bytes.decode()

        user = User.objects.get(user_id=user_id_str)

        try:
            OTPManager.create_and_send_otp(user.user_id, user.mobile_number, action="LOGIN", delivery_type="sms")
        except ValueError as e:
            raise HttpError(429, str(e))


    @staticmethod
    def logout(user: User, session_id: str = None, request=None):
        from .models import UserActivityLog
        duration = 0
        if session_id:
            first_login = UserActivityLog.objects.filter(
                user=user, 
                session_id=session_id, 
                action='LOGIN'
            ).order_by('timestamp').first()
            if first_login:
                delta = timezone.now() - first_login.timestamp
                duration = int(delta.total_seconds())

        AuthService.log_activity(
            user=user,
            action='LOGOUT',
            session_id=session_id,
            duration_seconds=duration,
            request=request
        )

    @staticmethod
    def refresh_token(refresh_token: str) -> Dict[str, Any]:
        payload = verify_token(refresh_token)
        if not payload:
            raise HttpError(401, "Invalid or expired refresh token")
            
        user_id = payload.get("user_id")
        session_id = payload.get("session_id")
        user = get_object_or_404(User, id=user_id)
        
        if not user.is_active:
            raise HttpError(403, "User account is inactive. Please contact administrator.")
            
        if not user.is_access_valid and not user.is_staff:
            raise HttpError(403, "Access expired. Please contact admin.")

        tokens = AuthService._generate_tokens(user, session_id)
        tokens['session_id'] = session_id
        return tokens

    @staticmethod
    def log_activity(user: User, action: str, session_id: str = None, 
                     page_name: str = None, page_url: str = None, 
                     duration_seconds: int = 0, request=None):
        from .models import UserActivityLog
        ip = None
        ua = None
        if request:
            ip = request.META.get('REMOTE_ADDR')
            ua = request.META.get('HTTP_USER_AGENT')

        # Aggregate duration if it's a page view or heartbeat in the same session
        if action not in ['LOGIN', 'LOGOUT'] and page_url and session_id:
            log_entry = UserActivityLog.objects.filter(
                user=user, 
                session_id=session_id, 
                page_url=page_url
            ).first()

            if log_entry:
                log_entry.duration_seconds += duration_seconds
                log_entry.timestamp = timezone.now()
                if not log_entry.page_name and page_name:
                    log_entry.page_name = page_name
                if ip: log_entry.ip_address = ip
                if ua: log_entry.user_agent = ua
                log_entry.save()
                return

        UserActivityLog.objects.create(
            user=user,
            session_id=session_id,
            action=action,
            page_name=page_name,
            page_url=page_url,
            duration_seconds=duration_seconds,
            ip_address=ip,
            user_agent=ua
        )

    @staticmethod
    def get_activity_summary(filters: dict, group_by_session: bool = True):
        from .models import UserActivityLog
        from django.db.models import Sum

        qs = UserActivityLog.objects.all()

        if filters.get('user_id'):
            qs = qs.filter(user__user_id=filters['user_id'])
        if filters.get('session_id'):
            qs = qs.filter(session_id=filters['session_id'])
        if filters.get('page_url'):
            qs = qs.filter(page_url=filters['page_url'])

        # Date Filtering Support
        if filters.get('start_date'):
            from django.utils.dateparse import parse_date
            import datetime
            s_date = filters['start_date']
            if isinstance(s_date, str):
                s_date = parse_date(s_date)
            if s_date:
                start_dt = timezone.make_aware(datetime.datetime.combine(s_date, datetime.time.min))
                qs = qs.filter(timestamp__gte=start_dt)

        if filters.get('end_date'):
            from django.utils.dateparse import parse_date
            import datetime
            e_date = filters['end_date']
            if isinstance(e_date, str):
                e_date = parse_date(e_date)
            if e_date:
                end_dt = timezone.make_aware(datetime.datetime.combine(e_date, datetime.time.max))
                qs = qs.filter(timestamp__lte=end_dt)

        # Exclude login/logout since we want page-wise duration
        qs = qs.exclude(action__in=['LOGIN', 'LOGOUT']).exclude(page_url__isnull=True)

        group_fields = ['user__user_id', 'page_url', 'page_name']
        if group_by_session:
            group_fields.append('session_id')

        aggregated = qs.values(*group_fields).annotate(
            total_duration=Sum('duration_seconds')
        ).order_by('-total_duration')

        results = []
        # Bulk prefetch LOGIN and LOGOUT logs for all returned sessions to avoid N+1 query pattern
        session_ids = [item.get('session_id') for item in aggregated if item.get('session_id')]
        
        login_map = {}
        logout_map = {}
        if session_ids:
            login_logs = UserActivityLog.objects.filter(
                session_id__in=session_ids,
                action='LOGIN'
            ).values('session_id', 'timestamp')
            for log in login_logs:
                login_map[log['session_id']] = log['timestamp']

            logout_logs = UserActivityLog.objects.filter(
                session_id__in=session_ids,
                action='LOGOUT'
            ).values('session_id', 'timestamp')
            for log in logout_logs:
                logout_map[log['session_id']] = log['timestamp']

        for item in aggregated:
            session_id = item.get('session_id')
            results.append({
                "user_id": item['user__user_id'],
                "session_id": session_id,
                "page_url": item['page_url'],
                "page_name": item['page_name'],
                "total_duration": item['total_duration'] or 0,
                "login_time": login_map.get(session_id) if session_id else None,
                "logout_time": logout_map.get(session_id) if session_id else None
            })
        return results

    @staticmethod
    def _generate_tokens(user: User, session_id: str = None) -> Dict[str, Any]:
        return {
            "access_token": create_access_token(user.id, session_id=session_id),
            "refresh_token": create_refresh_token(user.id, session_id=session_id),
            "user": User.objects.prefetch_related('states').get(id=user.id),
        }

