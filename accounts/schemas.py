from typing import Optional, List
from datetime import datetime
from ninja import Schema, ModelSchema, Field
from pydantic import EmailStr, field_validator, model_validator
from .models import User
from power.models.state import State
from core.utils.validators import (
    validate_email_format, validate_password_strength, validate_user_id, validate_state_user_id,
    validate_admin_user_id, validate_admin_password, validate_state_password
)


class StateSchema(ModelSchema):
    class Meta:
        model = State
        fields = ['id', 'name', 'code']


class UserOutSchema(Schema):
    id: int = Field(..., description="Internal database ID.")
    user_id: str = Field(..., description="Unique User ID.")
    email: str = Field(..., description="User's primary email address.")
    mobile_number: Optional[str] = Field(None, description="User's mobile number.")
    firstname: Optional[str] = Field(None, alias="first_name", description="Given name.")
    lastname: Optional[str] = Field(None, alias="last_name", description="Family name.")
    is_staff: bool = Field(..., description="True if the user has staff/admin dashboard access.")
    is_superuser: bool = Field(..., description="True if the user has full system permissions.")
    is_active: bool = Field(..., description="True if the account is currently enabled.")
    states: List[StateSchema] = Field([], description="List of states this user is assigned to.")
    access_expiry_date: Optional[datetime] = Field(None, description="Date when user access will expire (null for admins).")
    created_at: datetime = Field(..., description="Account creation timestamp.")
    updated_at: datetime = Field(..., description="Last account modification timestamp.")

    @model_validator(mode='after')
    def hide_expiry_for_admins(self):
        # Only Super Admins have lifetime validity (null expiry).
        # Admin users (is_staff=True, is_superuser=False) still have an expiry date.
        if self.is_superuser:
            self.access_expiry_date = None
        return self


class LoginSchema(Schema):
    user_id: str = Field(..., description="Your User ID (e.g., NVVN1234).", example="NVVN1234")
    password: str = Field(..., description="Your password.", example="NVVN@Admin2024")

    # No validator here — zero interference with existing login flow


class LoginInitiateResponseSchema(Schema):
    requires_otp: bool = Field(True, description="Indicates if OTP is required.")
    temp_token: str = Field(..., description="Temporary token for OTP verification.")
    message: str = Field(..., description="Status message.")


class VerifyLoginOTPSchema(Schema):
    temp_token: str = Field(..., description="Temporary token received from login.")
    otp: str = Field(..., description="6-digit OTP.")

    @field_validator('otp')
    @classmethod
    def validate_otp_format(cls, v: str) -> str:
        if not v.isdigit() or len(v) != 6:
            raise ValueError("OTP must be exactly a 6-digit numeric string.")
        return v


class ResendLoginOTPSchema(Schema):
    temp_token: str = Field(..., description="Temporary token received from login.")



class TokenSchema(Schema):
    access_token: str = Field(..., description="JWT access token used for authenticated requests.")
    refresh_token: str = Field(..., description="JWT refresh token used to obtain new access tokens.")
    session_id: str = Field(..., description="Unique session ID for activity tracking.")
    user: UserOutSchema = Field(..., description="Detailed profile information for the logged-in user.")


class RefreshTokenSchema(Schema):
    refresh_token: Optional[str] = Field(None, description="JWT refresh token to obtain a new access token.")


class UserActivitySchema(Schema):
    action: str = Field("PAGE_VIEW", description="Action type (defaults to PAGE_VIEW).")
    page_name: Optional[str] = Field(None, description="Human-readable name of the page.")
    page_url: Optional[str] = Field(None, description="Exact URL of the page.")
    duration_seconds: int = Field(0, description="Time spent on the page (in seconds).")
    session_id: Optional[str] = Field(None, description="Session ID (if not from token).")


class UserCreateSchema(Schema):
    """
    User creation schema.
    - Admin (is_staff=True): flexible user_id (e.g., ADMIN01), simple password (min 6 chars).
    - State User (is_staff=False): must use user_<state> format, strong password required.
    """
    user_id: str = Field(
        ...,
        description="User ID. Admin: flexible (e.g., ADMIN01, DELHIADM). State User: must start with 'user_' (e.g., user_delhi)."
    )
    email: EmailStr = Field(..., description="Unique email address for the new user.")
    password: str = Field(
        ...,
        description="Password. Admins: min 6 chars, any format. State Users: min 10 chars with uppercase, lowercase, number, special char."
    )
    firstname: Optional[str] = Field(None, description="First name.")
    lastname: Optional[str] = Field(None, description="Last name.")
    mobile_number: Optional[str] = Field(None, description="Mobile number.")
    is_staff: bool = Field(False, description="Set to True to grant Admin permissions.")
    is_superuser: bool = Field(False, description="Set to True to grant superuser permissions.")
    state_ids: List[int] = Field([], description="IDs of the states to assign this user to.")
    access_expiry_date: Optional[datetime] = Field(None, description="Initial expiry date for access.")

    @field_validator('email')
    @classmethod
    def validate_email(cls, v: str) -> str:
        return validate_email_format(v)

    @model_validator(mode='after')
    def validate_user_rules(self):
        if self.is_superuser:
            # Super Admin: flexible legacy rules
            self.user_id = validate_user_id(self.user_id)
            if len(self.password) < 6:
                raise ValueError("Super Admin password must be at least 6 characters long")
        elif self.is_staff:
            # Admin: Strict admin validation
            self.user_id = validate_admin_user_id(self.user_id)
            self.password = validate_admin_password(self.password)
        else:
            # State User: Strict state format & strong password
            self.user_id = validate_state_user_id(self.user_id)
            self.password = validate_state_password(self.password)

        return self



class UserUpdateSchema(Schema):
    """
    User update schema.
    - If is_staff=True in the update payload → Admin rules apply.
    - Otherwise → State User rules apply (if user_id or password is being changed).
    """
    user_id: Optional[str] = Field(None, description="Update User ID.")
    email: Optional[EmailStr] = Field(None, description="Update email.")
    password: Optional[str] = Field(None, description="Change password.")
    firstname: Optional[str] = Field(None, description="Update first name.")
    lastname: Optional[str] = Field(None, description="Update last name.")
    mobile_number: Optional[str] = Field(None, description="Update mobile number.")
    is_staff: Optional[bool] = Field(None, description="Toggle staff status.")
    is_superuser: Optional[bool] = Field(None, description="Toggle superuser status.")
    is_active: Optional[bool] = Field(None, description="Enable/Disable account.")
    state_ids: Optional[List[int]] = Field(None, description="Change assigned states.")
    access_expiry_date: Optional[datetime] = Field(None, description="Update access expiry.")

    @field_validator('email')
    @classmethod
    def validate_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return validate_email_format(v)




class ExpiryExtensionSchema(Schema):
    days: int = Field(7, gt=0, description="Number of days to extend the user's access by.")


class MessageSchema(Schema):
    message: str = Field(..., description="Status message.")


class SendOTPSchema(Schema):
    action: str = Field(..., description="Action for which OTP is requested. Must be 'PASSWORD_RESET' or 'PROFILE_UPDATE'.")

    @field_validator('action')
    @classmethod
    def validate_action(cls, v: str) -> str:
        valid_actions = ['PASSWORD_RESET', 'PROFILE_UPDATE']
        if v not in valid_actions:
            raise ValueError(f"Action must be one of {valid_actions}")
        return v


class VerifyOTPSchema(Schema):
    email: EmailStr = Field(..., description="Registered email of the user.")
    otp: str = Field(..., description="6-digit numeric OTP.")
    action: Optional[str] = Field(None, description="Optional action flow ('PASSWORD_RESET' or 'PROFILE_UPDATE').")

    @field_validator('otp')
    @classmethod
    def validate_otp_format(cls, v: str) -> str:
        if not v.isdigit() or len(v) != 6:
            raise ValueError("OTP must be exactly a 6-digit numeric string.")
        return v

    @field_validator('action')
    @classmethod
    def validate_action(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        valid_actions = ['PASSWORD_RESET', 'PROFILE_UPDATE']
        if v not in valid_actions:
            raise ValueError(f"Action must be one of {valid_actions}")
        return v

    @field_validator('email')
    @classmethod
    def validate_email(cls, v: str) -> str:
        return validate_email_format(v)


class SuperAdminPasswordResetSchema(Schema):
    current_password: str = Field(..., description="The current super admin password.")
    new_password: str = Field(..., description="The new strong password.")
    confirm_password: str = Field(..., description="Confirm the new password.")
    otp: str = Field(..., description="The 6-digit OTP sent to the registered email.")

    @model_validator(mode='after')
    def validate_passwords(self):
        if self.new_password != self.confirm_password:
            raise ValueError("New password and confirm password do not match.")
        if self.current_password == self.new_password:
            raise ValueError("New password cannot be the same as the current password.")
        self.new_password = validate_password_strength(self.new_password)
        return self


class SuperAdminProfileUpdateSchema(Schema):
    name: Optional[str] = Field(None, description="New full name. If provided, will be split into first and last name.")
    email: Optional[EmailStr] = Field(None, description="New email address.")
    mobile_number: Optional[str] = Field(None, description="New mobile number.")
    user_id: Optional[str] = Field(None, description="New user ID.")
    password: Optional[str] = Field(None, description="New password.")
    otp: str = Field(..., description="The 6-digit OTP sent to the CURRENT registered email.")

    @field_validator('email')
    @classmethod
    def val_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return validate_email_format(v)

    @field_validator('user_id')
    @classmethod
    def val_user_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return validate_user_id(v)

    @field_validator('password')
    @classmethod
    def val_password(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        # Super Admin password minimum length validation (legacy rule)
        if len(v) < 6:
            raise ValueError("Super Admin password must be at least 6 characters long")
        return v


class ActivitySummarySchema(Schema):
    user_id: str = Field(..., description="The User ID.")
    session_id: Optional[str] = Field(None, description="The Session ID (if grouped by session).")
    page_url: Optional[str] = Field(None, description="The URL of the page.")
    page_name: Optional[str] = Field(None, description="The name of the page.")
    total_duration: int = Field(0, description="Total cumulative duration in seconds.")
    login_time: Optional[datetime] = Field(None, description="Timestamp of the login event.")
    logout_time: Optional[datetime] = Field(None, description="Timestamp of the logout event.")

class ActivitySummaryQuerySchema(Schema):
    user_id: Optional[str] = Field(None, description="Filter by User ID.")
    session_id: Optional[str] = Field(None, description="Filter by Session ID.")
    page_url: Optional[str] = Field(None, description="Filter by exact Page URL.")
    group_by_session: bool = Field(True, description="If true, output groups by user, session, and page. If false, aggregates across all sessions for the user.")
    start_date: Optional[str] = Field(None, description="Filter start date (YYYY-MM-DD).")
    end_date: Optional[str] = Field(None, description="Filter end date (YYYY-MM-DD).")

    @field_validator('start_date', 'end_date')
    @classmethod
    def validate_date_format(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not v.strip():
            return None
        from django.utils.dateparse import parse_date
        parsed = parse_date(v)
        if not parsed:
            raise ValueError("Date must be in YYYY-MM-DD format.")
        return v
