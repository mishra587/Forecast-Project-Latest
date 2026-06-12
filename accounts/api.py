from typing import List
from django.shortcuts import get_object_or_404
from ninja import Router, Query
from ninja.errors import HttpError
from .models import User
from .schemas import (
    LoginSchema, TokenSchema, UserOutSchema, UserCreateSchema, 
    UserUpdateSchema, ExpiryExtensionSchema, MessageSchema, UserActivitySchema,
    SendOTPSchema, SuperAdminPasswordResetSchema, SuperAdminProfileUpdateSchema,
    ActivitySummarySchema, ActivitySummaryQuerySchema, RefreshTokenSchema, VerifyOTPSchema,
    LoginInitiateResponseSchema, VerifyLoginOTPSchema, ResendLoginOTPSchema
)
from .services import UserService, AuthService
from .dependencies import api_auth, is_admin, has_valid_access
from core.schemas.base import PaginationQuery, PaginatedResponse

auth_router = Router(tags=["Authentication"])
admin_router = Router(tags=["Admin Management"], auth=api_auth)

# --- Auth APIs ---

@auth_router.post(
    "/login", 
    response={200: LoginInitiateResponseSchema, 401: MessageSchema, 403: MessageSchema, 429: MessageSchema}, 
    auth=None,
    summary="Initiate User Login (MFA)",
    description="""
    Authenticates a user and triggers a Mobile OTP.
    - **User ID**: Must follow the `user_<state>` format.
    - **Security**: Account will be blocked after 5 failed attempts.
    """
)
def login(request, data: LoginSchema):
    return AuthService.login(data.user_id, data.password, request=request)

@auth_router.post(
    "/login/verify-otp", 
    response={200: TokenSchema, 401: MessageSchema}, 
    auth=None,
    summary="Verify Login OTP",
    description="Verifies the OTP sent to the user's mobile and returns JWT tokens."
)
def verify_login_otp(request, data: VerifyLoginOTPSchema):
    return AuthService.verify_login_otp(data.temp_token, data.otp, request=request)

@auth_router.post(
    "/login/resend-otp", 
    response={200: MessageSchema, 401: MessageSchema, 429: MessageSchema}, 
    auth=None,
    summary="Resend Login OTP",
    description="Resends the login OTP. Enforces a 60-second cooldown and max 3 resends."
)
def resend_login_otp(request, data: ResendLoginOTPSchema):
    AuthService.resend_login_otp(data.temp_token)
    return {"message": "OTP resent successfully."}

@auth_router.post(
    "/logout",
    response=MessageSchema,
    auth=api_auth,
    summary="User Logout",
    description="Logs the user out and records the logout timestamp."
)
def logout(request):
    # Get session_id from token if possible
    session_id = getattr(request, 'session_id', None)
    AuthService.logout(request.auth, session_id=session_id, request=request)
    return {"message": "Logged out successfully"}

@auth_router.post(
    "/refresh", 
    response={200: TokenSchema, 400: MessageSchema, 401: MessageSchema, 403: MessageSchema}, 
    auth=None,
    summary="Refresh Access Token",
    description="""
    Uses a long-lived refresh token to obtain a new short-lived access token.
    - **Refresh Token**: Must be sent in the JSON body.
    """
)
def refresh(request, data: RefreshTokenSchema):
    if not data or not data.refresh_token or not data.refresh_token.strip():
        raise HttpError(400, "Missing refresh token")
    try:
        return AuthService.refresh_token(data.refresh_token)
    except HttpError as e:
        raise e
    except Exception as e:
        raise HttpError(401, f"Invalid or expired refresh token: {str(e)}")

@auth_router.get(
    "/me", 
    response=UserOutSchema, 
    auth=api_auth,
    summary="Get Current User Profile",
    description="Retrieves the full profile of the currently logged-in user."
)
def me(request):
    return request.auth

@auth_router.post(
    "/activity/log",
    response=MessageSchema,
    auth=api_auth,
    summary="Log User Activity",
    description="Records page visits, durations, and heartbeats."
)
def log_activity(request, data: UserActivitySchema):
    # Use session_id from payload or fallback to token session
    session_id = data.session_id or getattr(request, 'session_id', None)
    AuthService.log_activity(
        user=request.auth,
        action=data.action,
        session_id=session_id,
        page_name=data.page_name,
        page_url=data.page_url,
        duration_seconds=data.duration_seconds,
        request=request
    )
    return {"message": "Activity logged"}

@auth_router.post(
    "/super-admin/send-otp",
    response=MessageSchema,
    auth=api_auth,
    summary="Send OTP to Super Admin",
    description="Sends an OTP to the registered email of the authenticated Super Admin."
)
def send_super_admin_otp(request, data: SendOTPSchema):
    user = request.auth
    if not user.is_superuser:
        from ninja.errors import HttpError
        raise HttpError(403, "Only Super Admin can request this OTP.")
    AuthService.send_otp(user, data.action)
    return {"message": f"OTP sent successfully for {data.action}."}

@auth_router.post(
    "/super-admin/password-reset",
    response=MessageSchema,
    auth=api_auth,
    summary="Super Admin Password Reset",
    description="Resets the password for the Super Admin using OTP verification."
)
def super_admin_password_reset(request, data: SuperAdminPasswordResetSchema):
    user = request.auth
    if not user.is_superuser:
        from ninja.errors import HttpError
        raise HttpError(403, "Only Super Admin can use this endpoint.")
    UserService.super_admin_password_reset(user, data.dict())
    return {"message": "Password reset successfully."}

@auth_router.post(
    "/super-admin/update-profile",
    response=UserOutSchema,
    auth=api_auth,
    summary="Super Admin Profile Update",
    description="Updates the email and mobile number for the Super Admin using OTP verification."
)
def super_admin_update_profile(request, data: SuperAdminProfileUpdateSchema):
    user = request.auth
    if not user.is_superuser:
        from ninja.errors import HttpError
        raise HttpError(403, "Only Super Admin can use this endpoint.")
    return UserService.super_admin_update_profile(user, data.dict())

@auth_router.post(
    "/verify-otp",
    response={200: MessageSchema, 400: MessageSchema, 401: MessageSchema, 403: MessageSchema},
    summary="Verify OTP Code",
    description="Validates a 6-digit OTP code against the user's registered email."
)
def verify_otp(request, data: VerifyOTPSchema):
    from django.core.cache import cache
    from core.utils.otp import OTPManager
    from .models import User
    from ninja.errors import HttpError

    email = data.email
    otp = data.otp
    action = data.action

    if not email or not otp:
        raise HttpError(400, "Missing OTP or email")

    user = User.objects.filter(email__iexact=email).first()
    if not user:
        raise HttpError(401, "Invalid or expired OTP")

    target_action = action
    if not target_action:
        for act in ["PASSWORD_RESET", "PROFILE_UPDATE"]:
            cache_key = OTPManager._get_cache_key(user.user_id, act)
            if cache.get(cache_key):
                target_action = act
                break

    if not target_action:
        raise HttpError(401, "Invalid or expired OTP")

    try:
        OTPManager.verify_otp(user.user_id, target_action, otp)
        return {"message": "OTP verified successfully."}
    except ValueError as e:
        error_msg = str(e)
        if "expired" in error_msg.lower() or "exist" in error_msg.lower():
            raise HttpError(401, "Invalid or expired OTP")
        elif "attempts" in error_msg.lower():
            raise HttpError(401, "Too many failed OTP attempts. Please request a new OTP later.")
        else:
            raise HttpError(401, "Invalid or expired OTP")

# --- Admin APIs ---

@admin_router.post(
    "/users/create", 
    response=UserOutSchema,
    summary="Create New User Account",
    description="""
    Allows administrators to register a new user in the system.
    - **Validation**: Enforces `user_<state>` format and strong passwords.
    - **Multiple Users**: Supports multiple users for the same state.
    """
)
@is_admin
def create_user(request, data: UserCreateSchema):
    return UserService.create_user(data.dict())

@admin_router.put(
    "/users/update/{user_id}", 
    response=UserOutSchema,
    summary="Update Existing User Profile",
    description="Updates the profile information or permissions for a specific user."
)
@is_admin
def update_user(request, user_id: int, data: UserUpdateSchema):
    return UserService.update_user(user_id, data.dict(exclude_unset=True))

@admin_router.delete(
    "/users/delete/{user_id}", 
    response=MessageSchema,
    summary="Deactivate User (Soft Delete)",
    description="""
    Deactivates a user account. The user will no longer be able to log in.
    - **Note**: The user record is preserved for audit logs.
    """
)
@is_admin
def delete_user(request, user_id: int):
    UserService.delete_user(user_id)
    return {"message": "User deactivated successfully"}

@admin_router.get(
    "/users/list", 
    response=PaginatedResponse[UserOutSchema],
    summary="List and Filter All Users",
    description="""
    Fetches a paginated list of all registered users.
    - **Pagination**: Supports 'page' and 'page_size' parameters.
    - **Ordering**: Users are sorted by creation date (newest first).
    """
)
@is_admin
def list_users(request, query: PaginationQuery = Query(...)):
    qs = User.objects.all().order_by("-id")
    total = qs.count()
    start = (query.page - 1) * query.page_size
    end = start + query.page_size
    results = list(qs[start:end])
    
    return {
        "count": total,
        "page": query.page,
        "page_size": query.page_size,
        "has_next": end < total,
        "has_previous": start > 0,
        "results": results,
    }

@admin_router.post(
    "/users/{user_id}/extend-expiry", 
    response=UserOutSchema,
    summary="Extend User Access Duration",
    description="""
    Adds a specific number of days to a user's access expiration date using their 8-character User ID.
    - **Use Case**: Typically used for extending limited-term accounts.
    - **Admin Note**: Staff/Superusers have infinite access by default.
    """
)
@is_admin
def extend_expiry(
    request, 
    user_id: str,
    data: ExpiryExtensionSchema = None
):
    return UserService.extend_expiry(user_id, data.days)

@admin_router.get(
    "/activity/summary",
    response=PaginatedResponse[ActivitySummarySchema],
    summary="Activity Summary Report",
    description="""
    Returns optimized, cumulative page-wise duration data.
    - **Aggregation**: Groups by user, page, and optionally session.
    - **Pagination**: Supports 'page' and 'page_size' parameters.
    """
)
@is_admin
def list_activity_summary(
    request, 
    query: PaginationQuery = Query(...), 
    filters: ActivitySummaryQuerySchema = Query(...)
):
    results = AuthService.get_activity_summary(
        filters.dict(exclude_unset=True),
        group_by_session=filters.group_by_session
    )
    
    total = len(results)
    start = (query.page - 1) * query.page_size
    end = start + query.page_size
    paginated_results = results[start:end]
    
    return {
        "count": total,
        "page": query.page,
        "page_size": query.page_size,
        "has_next": end < total,
        "has_previous": start > 0,
        "results": paginated_results,
    }
