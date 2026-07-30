import secrets

jwt_secret_key = secrets.token_urlsafe(64)
jwt_refresh_secret = secrets.token_urlsafe(64)

print("JWT_SECRET_KEY=", jwt_secret_key)
print("JWT_REFRESH_SECRET=", jwt_refresh_secret)