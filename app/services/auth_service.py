from datetime import datetime, timezone
from fastapi import HTTPException, status

from app.repositories.user_repository import UserRepository
from app.repositories.token_repository import TokenRepository
from app.models.user_model import User, RefreshToken
from app.schemas.auth_schema import (
    RegisterRequest, LoginRequest, ChangePasswordRequest,
    ResetPasswordRequest
)
from app.utils.security import (
    get_password_hash, verify_password, create_access_token,
    create_refresh_token, create_reset_password_token,
    create_verification_token, decode_action_token
)

class AuthService:
    def __init__(self, user_repo: UserRepository, token_repo: TokenRepository):
        self.user_repo = user_repo
        self.token_repo = token_repo

    async def register_user(self, data: RegisterRequest) -> User:
        user = await self.user_repo.get_by_email(data.email)
        if user:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email already exists")
        
        new_user = User(
            first_name=data.first_name,
            last_name=data.last_name,
            email=data.email,
            password_hash=get_password_hash(data.password)
        )
        return await self.user_repo.create(new_user)

    async def authenticate_user(self, data: LoginRequest) -> dict:
        user = await self.user_repo.get_by_email(data.email)
        
        if not user or not verify_password(data.password, user.password_hash):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Credentials")
            
        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Inactive User")
            
        user.last_login = datetime.now(timezone.utc)
        await self.user_repo.update(user)
        
        access_token = create_access_token(subject=user.email)
        refresh_token_str = create_refresh_token(subject=user.email)
        
        # Store refresh token in db
        db_refresh_token = RefreshToken(
            user_id=user.id,
            token_hash=get_password_hash(refresh_token_str),
            expires_at=datetime.now(timezone.utc)
        )
        
        decoded_refresh = decode_action_token(refresh_token_str)
        if decoded_refresh:
            db_refresh_token.expires_at = datetime.fromtimestamp(decoded_refresh["exp"], tz=timezone.utc)
            
        await self.token_repo.create(db_refresh_token)
        
        return {
            "access_token": access_token,
            "refresh_token": refresh_token_str,
            "token_type": "bearer",
            "expires_in": 30 * 60, # 30 mins in seconds
            "user_details": user
        }

    async def refresh_access_token(self, refresh_token: str) -> dict:
        payload = decode_action_token(refresh_token)
        if not payload or payload.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Refresh Token")
            
        email = payload.get("sub")
        user = await self.user_repo.get_by_email(email)
        
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User Not Found")
            
        active_tokens = await self.token_repo.get_by_user_id(user.id)
        
        valid_token_db = None
        for t in active_tokens:
            if not t.revoked and verify_password(refresh_token, t.token_hash):
                valid_token_db = t
                break
                
        if not valid_token_db:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Refresh Token")
            
        if valid_token_db.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Expired Token")
            
        # Revoke old refresh token
        valid_token_db.revoked = True
        await self.token_repo.update(valid_token_db)
        
        # Issue new tokens
        access_token = create_access_token(subject=user.email)
        new_refresh_token_str = create_refresh_token(subject=user.email)
        
        decoded_refresh = decode_action_token(new_refresh_token_str)
        new_db_refresh_token = RefreshToken(
            user_id=user.id,
            token_hash=get_password_hash(new_refresh_token_str),
            expires_at=datetime.fromtimestamp(decoded_refresh["exp"], tz=timezone.utc) if decoded_refresh else datetime.now(timezone.utc)
        )
        
        await self.token_repo.create(new_db_refresh_token)
        
        return {
            "access_token": access_token,
            "refresh_token": new_refresh_token_str
        }

    async def logout(self, refresh_token: str) -> None:
        payload = decode_action_token(refresh_token)
        if not payload:
            return 
            
        email = payload.get("sub")
        user = await self.user_repo.get_by_email(email)
        if not user:
            return
            
        active_tokens = await self.token_repo.get_active_by_user_id(user.id)
        
        for t in active_tokens:
            if verify_password(refresh_token, t.token_hash):
                t.revoked = True
                await self.token_repo.update(t)
                break

    async def logout_all(self, user: User) -> None:
        await self.token_repo.delete_all_for_user(user.id)

    async def change_password(self, user: User, data: ChangePasswordRequest) -> None:
        if not verify_password(data.old_password, user.password_hash):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password Mismatch")
            
        user.password_hash = get_password_hash(data.new_password)
        await self.user_repo.update(user)
        await self.token_repo.delete_all_for_user(user.id)

    async def generate_forgot_password_token(self, email: str) -> str:
        user = await self.user_repo.get_by_email(email)
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User Not Found")
            
        return create_reset_password_token(email)

    async def reset_password(self, data: ResetPasswordRequest) -> None:
        payload = decode_action_token(data.token)
        if not payload or payload.get("type") != "reset_password":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expired Token or Invalid Token")
            
        email = payload.get("sub")
        user = await self.user_repo.get_by_email(email)
        
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User Not Found")
            
        user.password_hash = get_password_hash(data.new_password)
        await self.user_repo.update(user)
        await self.token_repo.delete_all_for_user(user.id)

    async def verify_email_token(self, token: str) -> User:
        payload = decode_action_token(token)
        if not payload or payload.get("type") != "verify_email":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expired Token or Invalid Token")
            
        email = payload.get("sub")
        user = await self.user_repo.get_by_email(email)
        
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User Not Found")
            
        if user.is_verified:
            return user
            
        user.is_verified = True
        return await self.user_repo.update(user)

    async def resend_verification_email(self, email: str) -> str:
        user = await self.user_repo.get_by_email(email)
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User Not Found")
            
        if user.is_verified:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="User already verified")
            
        return create_verification_token(email)
