from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker
import datetime
import bcrypt

# Configuration
DATABASE_URL = "sqlite:///../pov_scanner.db"

# Setting check_same_thread=False is needed for SQLite to work with FastAPI async loops reliably
engine = create_engine(
    DATABASE_URL, connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

# Password Hashing
def verify_password(plain_password, hashed_password):
    if not isinstance(hashed_password, str):
        hashed_password = hashed_password.decode('utf-8')
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def get_password_hash(password):
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

# Models

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    is_verified = Column(Boolean, default=False)
    verification_code = Column(String, nullable=True)
    is_admin = Column(Boolean, default=False)

class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    target = Column(String) # URL or 'Source Code Snippet'
    scan_type = Column(String) # DAST or SAST
    issues_found = Column(Integer)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    # Ideally vulnerabilities list would be stored in a separate table, but keeping it simple for the MVP


def init_db():
    Base.metadata.create_all(bind=engine)
    
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
