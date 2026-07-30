from fastapi import APIRouter, Depends, status
from fastapi.security import OAuth2PasswordRequestForm
from app.schemas.auth_schema import (
    RegisterRequest, RegisterResponse, LoginRequest, LoginResponse, 
    RefreshTokenRequest, ForgotPasswordRequest, ResetPasswordRequest, 
    ChangePasswordRequest, UserResponse, ErrorResponse
)
from app.services.auth_service import AuthService
from app.dependencies.auth_deps import (
    get_auth_service, get_current_user, get_current_active_user, get_current_verified_user
)
from app.models.user_model import User
from fastapi import Form

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
    responses={401: {"model": ErrorResponse}, 400: {"model": ErrorResponse}, 404: {"model": ErrorResponse}}
)

@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register(data: RegisterRequest, auth_service: AuthService = Depends(get_auth_service)):
    """Register a new user."""
    user = await auth_service.register_user(data)
    return RegisterResponse(message="User created successfully", user=user)

@router.post("/login", response_model=LoginResponse)
async def login(
    username: str = Form(...), 
    password: str = Form(...), 
    auth_service: AuthService = Depends(get_auth_service)
):
    """Authenticate user and return JWT tokens."""
    login_request = LoginRequest(email=username, password=password)
    return await auth_service.authenticate_user(login_request)

@router.post("/refresh")
async def refresh_token(data: RefreshTokenRequest, auth_service: AuthService = Depends(get_auth_service)):
    """Refresh access token using a valid refresh token."""
    return await auth_service.refresh_access_token(data.refresh_token)

@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(data: RefreshTokenRequest, auth_service: AuthService = Depends(get_auth_service)):
    """Logout current session by invalidating the refresh token."""
    await auth_service.logout(data.refresh_token)
    return None

@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
async def logout_all(current_user: User = Depends(get_current_user), auth_service: AuthService = Depends(get_auth_service)):
    """Logout all devices by invalidating all active refresh tokens for the user."""
    await auth_service.logout_all(current_user)
    return None

@router.get("/me", response_model=UserResponse)
async def get_current_user_details(current_user: User = Depends(get_current_user)):
    """Get current authenticated user details."""
    return current_user

@router.post("/change-password", status_code=status.HTTP_200_OK)
async def change_password(data: ChangePasswordRequest, current_user: User = Depends(get_current_user), auth_service: AuthService = Depends(get_auth_service)):
    """Change user password."""
    await auth_service.change_password(current_user, data)
    return {"message": "Password updated successfully"}

@router.post("/forgot-password", status_code=status.HTTP_200_OK)
async def forgot_password(data: ForgotPasswordRequest, auth_service: AuthService = Depends(get_auth_service)):
    """Generate a password reset token (returns token in response for testing)."""
    token = await auth_service.generate_forgot_password_token(data.email)
    return {"message": "Password reset token generated", "token": token}

@router.post("/reset-password", status_code=status.HTTP_200_OK)
async def reset_password(data: ResetPasswordRequest, auth_service: AuthService = Depends(get_auth_service)):
    """Reset password using token."""
    await auth_service.reset_password(data)
    return {"message": "Password has been reset successfully"}

@router.post("/verify-email", status_code=status.HTTP_200_OK)
async def verify_email(token: str, auth_service: AuthService = Depends(get_auth_service)):
    """Verify user email."""
    await auth_service.verify_email_token(token)
    return {"message": "Email verified successfully"}

@router.post("/resend-verification", status_code=status.HTTP_200_OK)
async def resend_verification(data: ForgotPasswordRequest, auth_service: AuthService = Depends(get_auth_service)):
    """Resend email verification token (returns token in response for testing)."""
    token = await auth_service.resend_verification_email(data.email)
    return {"message": "Verification token generated", "token": token}
