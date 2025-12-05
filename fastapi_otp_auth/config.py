from pydantic_settings import BaseSettings
import os

# DO NOT a value for a field in this file.
# Use environment variables or a .env file.

# to create .env file, you can copy .env.example file and rename it to .env
# then fill the values in it.

class Settings(BaseSettings):
    # Database settings
    DATABASE_URL: str = "mysql+pymysql://root:@127.0.0.1:3306/test_db"

    # JWT settings
    SECRET_KEY: str = "your-super-secret-key"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    class Config:
        env_file = ".env"
        # uncomment the following line to load .env file
        # extra = "allow"

settings = Settings()
