import os
from dotenv import load_dotenv
from pydantic_settings import BaseSettings

load_dotenv()

class Settings(BaseSettings):
    sqlalchemy_string: str = os.getenv("POSTGRESQL_URL", "postgresql+asyncpg://postgres:password1234@localhost/auth-db")
    jwt_secret_key: str = os.getenv("JWT_SECRET_KEY", "your-super-secret-jwt-key")
    jwt_refresh_secret: str = os.getenv("JWT_REFRESH_SECRET", "your-super-secret-jwt-refresh-key")
    jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")
    access_token_expire_minutes: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))
    refresh_token_expire_days: int = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))

settings = Settings()