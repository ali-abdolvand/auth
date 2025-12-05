from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta, timezone
import pyotp
from config import settings

# ==============================================================================
# 1. Database Setup
# ==============================================================================

# ساخت URL دیتابیس از تنظیمات
DATABASE_URL = settings.DATABASE_URL

# ایجاد موتور SQLAlchemy برای اتصال به دیتابیس
engine = create_engine(DATABASE_URL)

# ایجاد یک SessionLocal class برای ساخت session های دیتابیس
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base class برای مدل های ORM
Base = declarative_base()

# Dependency برای گرفتن session دیتابیس در هر request
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ==============================================================================
# 2. SQLAlchemy ORM Model
# ==============================================================================

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    username = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    otp_secret = Column(String(255), nullable=False)

# ==============================================================================
# 3. Pydantic Schemas (برای اعتبارسنجی ورودی و خروجی)
# ==============================================================================

class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str

class UserOut(BaseModel):
    id: int
    username: str
    email: EmailStr

    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    token_type: str

class OtpLogin(BaseModel):
    username: str
    password: str

class OtpVerify(BaseModel):
    username: str
    otp: str

# ==============================================================================
# 4. Security & Authentication Helpers
# ==============================================================================

# Context برای هش کردن رمز عبور
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Schema برای دریافت توکن از کاربر
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token") # در این پروژه از این استفاده مستقیم نمی کنیم

# تابع برای هش کردن رمز عبور
def get_password_hash(password):
    return pwd_context.hash(password)

# تابع برای تایید رمز عبور
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

# تابع برای ایجاد توکن دسترسی (JWT)
def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt

# تابع برای گرفتن کاربر فعلی از روی توکن
async def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise credentials_exception
    return user

# ==============================================================================
# 5. FastAPI Application
# ==============================================================================

app = FastAPI(
    title="FastAPI OTP Auth",
    description="یک سیستم لاگین و ثبت نام با قابلیت OTP.",
    version="1.0.0"
)

# ساخت جداول در دیتابیس (اگر وجود نداشته باشند)
# این خط معمولا در پروژه های بزرگ با ابزارهایی مثل Alembic مدیریت می شود
Base.metadata.create_all(bind=engine)


# ==============================================================================
# 6. API Endpoints
# ==============================================================================

@app.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register_user(user: UserCreate, db: Session = Depends(get_db)):
    """
    Endpoint برای ثبت نام کاربر جدید.
    - نام کاربری و ایمیل نباید تکراری باشد.
    - رمز عبور هش می شود.
    - یک کلید مخفی OTP برای کاربر ساخته می شود.
    """
    db_user = db.query(User).filter(User.username == user.username).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Username already registered")
    db_email = db.query(User).filter(User.email == user.email).first()
    if db_email:
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed_password = get_password_hash(user.password)
    otp_secret = pyotp.random_base32()

    new_user = User(
        username=user.username,
        email=user.email,
        hashed_password=hashed_password,
        otp_secret=otp_secret
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@app.post("/login")
def login_for_otp(form_data: OtpLogin, db: Session = Depends(get_db)):
    """
    Endpoint برای لاگین و دریافت OTP.
    - کاربر را با نام کاربری و رمز عبور احراز هویت می کند.
    - اگر موفق بود، یک OTP تولید کرده و **(برای تست)** برمی گرداند.
    - **در دنیای واقعی، این OTP باید از طریق SMS یا ایمیل ارسال شود.**
    """
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )

    # تولید OTP
    totp = pyotp.TOTP(user.otp_secret)
    otp_code = totp.now()

    # در اینجا باید OTP را به کاربر ارسال کنیم (مثلا با ایمیل)
    # اما برای سادگی در این پروژه، آن را مستقیما برمی گردانیم.
    return {"message": "OTP sent successfully", "otp_for_testing": otp_code}


@app.post("/verify-otp", response_model=Token)
def verify_otp_and_get_token(otp_data: OtpVerify, db: Session = Depends(get_db)):
    """
    Endpoint برای تایید OTP و دریافت توکن JWT.
    - OTP ارسال شده توسط کاربر را با کلید مخفی کاربر تایید می کند.
    - در صورت تایید، یک توکن دسترسی JWT صادر می کند.
    """
    user = db.query(User).filter(User.username == otp_data.username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    totp = pyotp.TOTP(user.otp_secret)
    if not totp.verify(otp_data.otp):
        raise HTTPException(status_code=400, detail="Invalid OTP")

    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/users/me", response_model=UserOut)
async def read_users_me(current_user: User = Depends(get_current_user)):
    """
    یک Endpoint محافظت شده که فقط با توکن معتبر قابل دسترسی است.
    اطلاعات کاربر لاگین کرده را برمی گرداند.
    """
    return current_user

# ==============================================================================
# 7. Uvicorn Runner
# ==============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
