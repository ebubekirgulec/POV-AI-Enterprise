import asyncio
import time
import random
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
import jwt

from fastapi import FastAPI, HTTPException, Request, Depends, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session
import tempfile
import zipfile
import shutil
import os

from utils.ai_engine import AIEngine
from database import init_db, get_db, User, get_password_hash, verify_password, ScanResult

app = FastAPI(
    title="POV AI Enterprise API",
    description="Advanced backend API for static code analysis, dynamic URL scanning, and AI training.",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

engine = AIEngine()

# --- Initialize DB ---
init_db()

# --- Configurations & State ---
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SENDER_EMAIL = "your_email@gmail.com"  
SENDER_PASSWORD = "your_app_password"
ADMIN_EMAIL = "ebubekirglcc@gmail.com"
SECRET_KEY = "EnterpriseSecurePOVKeyUpgradeTo32CharsLongForSHA256"
ALGORITHM = "HS256"

login_logs = []
admin_state = {"current_code": None, "code_expires": 0}

# --- Models ---
class CodeScanRequest(BaseModel):
    code: str
    language: str = "auto"

class UrlScanRequest(BaseModel):
    url: str

class RegisterRequest(BaseModel):
    email: str
    username: str
    password: str

class VerifyEmailRequest(BaseModel):
    email: str
    code: str

class LoginRequest(BaseModel):
    identifier: str
    password: str

class AdminVerifyRequest(BaseModel):
    code: str

# --- Helper Functions ---
def create_access_token(data: dict, expires_delta: timedelta):
    to_encode = data.copy()
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def send_email(to_email: str, subject: str, body: str):
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 📧 PREPARING EMAIL TO: {to_email}")
    print(f"Subject: {subject}")
    print(f"Body:\n{body}\n")
    
    if SENDER_EMAIL == "your_email@gmail.com":
        print("⚠️  [WARNING] Real email not sent because SMTP credentials are not configured in backend/main.py.")
        print("⚠️  To bypass during testing, check the terminal output for your Verification Code.")
        return True
        
    try:
        msg = MIMEMultipart()
        msg['From'] = f"POV AI Enterprise <{SENDER_EMAIL}>"
        msg['To'] = to_email
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain'))
        
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SENDER_EMAIL, SENDER_PASSWORD)
        server.send_message(msg)
        server.quit()
        print("✅ Email sent successfully via SMTP protocol.")
        return True
    except Exception as e:
        print(f"❌ [ERROR] Failed to send email via SMTP. Check credentials or firewall. Error: {e}")
        return False

def get_current_user(request: Request, db: Session = Depends(get_db)):
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        raise HTTPException(status_code=401, detail="Authentication token missing. Please login.")
    
    token = auth_header.split(" ")[1]
    
    # Handle sysadmin special token
    if token == "admin-secure-token-x-2026":
        return User(username="SysAdmin", is_admin=True)
        
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid session token.")
        
        user = db.query(User).filter(User.username == username).first()
        if not user:
             raise HTTPException(status_code=401, detail="User account not found or session invalid.")
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired. Please login again.")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication token.")

# --- Endpoints ---
@app.get("/")
def read_root():
    return {"status": "Enterprise AI Scanner Online"}

@app.post("/api/register")
async def register_user(req: RegisterRequest, db: Session = Depends(get_db)):
    req_email = req.email.lower().strip()
    req_user = req.username.lower().strip()
    
    if db.query(User).filter(User.email == req_email).first():
        raise HTTPException(status_code=400, detail="Email already registered.")
        
    if db.query(User).filter(User.username == req_user).first():
        raise HTTPException(status_code=400, detail="Username already exists.")
        
    if req_user == "admin":
        raise HTTPException(status_code=400, detail="Reserved administrative username.")

    code = str(random.randint(100000, 999999))
    
    new_user = User(
        username=req_user,
        email=req_email,
        hashed_password=get_password_hash(req.password),
        is_verified=False,
        verification_code=code
    )
    db.add(new_user)
    db.commit()
    
    send_email(
        to_email=req_email,
        subject="POV AI - Account Verification",
        body=f"Welcome {req.username}!\n\nYour 6-digit verification code is: {code}\n\nDo not share this code with anyone."
    )
    
    return {"status": "success"}

@app.post("/api/verify_email")
async def verify_email(req: VerifyEmailRequest, db: Session = Depends(get_db)):
    req_email = req.email.lower().strip()
    user = db.query(User).filter(User.email == req_email).first()
    
    if not user:
        raise HTTPException(status_code=404, detail="Email account not found in registry.")
        
    if user.verification_code == req.code:
        user.is_verified = True
        user.verification_code = None
        db.commit()
        return {"status": "success", "message": "Email address verified."}
    else:
        raise HTTPException(status_code=400, detail="Incorrect verification code.")

@app.post("/api/login")
async def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "Unknown"
    ident = req.identifier.lower().strip()
    
    if ident == "admin":
         login_logs.insert(0, {"timestamp": datetime.utcnow().isoformat(), "ip": client_ip, "user": "admin_violation_attempt", "status": "failed"})
         raise HTTPException(status_code=403, detail="Standard login is forbidden for root administrators.")

    user = db.query(User).filter((User.username == ident) | (User.email == ident)).first()
            
    if not user or not verify_password(req.password, user.hashed_password):
        login_logs.insert(0, {"timestamp": datetime.utcnow().isoformat(), "ip": client_ip, "user": req.identifier, "status": "failed_auth"})
        raise HTTPException(status_code=401, detail="Invalid account credentials.")
        
    if not user.is_verified:
        raise HTTPException(status_code=403, detail="Unverified email address. Please verify your email first.")
         
    login_logs.insert(0, {"timestamp": datetime.utcnow().isoformat(), "ip": client_ip, "user": user.username, "status": "success_login"})
    
    # Generate JWT
    access_token_expires = timedelta(minutes=60*24) # 1 day
    access_token = create_access_token(data={"sub": user.username}, expires_delta=access_token_expires)
    
    return {"status": "success", "token": access_token, "username": user.username}

@app.post("/api/admin/request_code")
async def request_admin_code(request: Request):
    client_ip = request.client.host if request.client else "Unknown"
    
    code = str(random.randint(100000, 999999))
    admin_state["current_code"] = code
    admin_state["code_expires"] = time.time() + 300 # valid for 5 mins
    
    login_logs.insert(0, {"timestamp": datetime.utcnow().isoformat(), "ip": client_ip, "user": "ADMIN_SYSTEM", "status": "requested_access_code"})
    
    send_email(
        to_email=ADMIN_EMAIL,
        subject="URGENT: Admin Access Code",
        body=f"An administrative login was requested from IP Address: {client_ip}.\n\nYour Admin 2FA Verification Code is: {code}\n\nThis code expires in 5 minutes."
    )
    return {"status": "success"}

@app.post("/api/admin/verify")
async def verify_admin(req: AdminVerifyRequest, request: Request):
    client_ip = request.client.host if request.client else "Unknown"
    
    if admin_state["current_code"] and admin_state["current_code"] == req.code and time.time() < admin_state["code_expires"]:
        admin_state["current_code"] = None
        login_logs.insert(0, {"timestamp": datetime.utcnow().isoformat(), "ip": client_ip, "user": "ROOT_ADMIN", "status": "success_login"})
        return {"status": "success", "admin_token": "admin-secure-token-x-2026"}
    else:
        login_logs.insert(0, {"timestamp": datetime.utcnow().isoformat(), "ip": client_ip, "user": "ROOT_ADMIN", "status": "failed_2fa"})
        raise HTTPException(status_code=401, detail="Invalid, expired, or previously used admin code.")

@app.get("/api/admin/logs")
async def get_admin_logs():
    return {"logs": login_logs}

@app.post("/api/scan/code")
async def scan_code(request: CodeScanRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not request.code.strip():
        raise HTTPException(status_code=400, detail="Empty code payload.")
    start_time = time.time()
    
    engine_results = engine.scan_code(request.code, request.language)
    vulnerabilities = engine_results.get("vulnerabilities", [])
    remediated_code = engine_results.get("remediated_code")
    
    # Store result in persistent db
    if getattr(user, 'id', None):
        scan = ScanResult(user_id=user.id, target="Source Code Snippet", scan_type="SAST", issues_found=len(vulnerabilities))
        db.add(scan)
        db.commit()
    
    return {
        "status": "success",
        "scan_time_ms": int((time.time() - start_time) * 1000),
        "target": f"Source Code Snippet",
        "issues_found": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
        "remediated_code": remediated_code
    }

@app.post("/api/scan/url")
async def scan_url(request: UrlScanRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not request.url.strip():
        raise HTTPException(status_code=400, detail="Empty URL payload.")
    start_time = time.time()
    
    engine_results = engine.scan_url(request.url)
    vulnerabilities = engine_results.get("vulnerabilities", [])
    remediated_code = engine_results.get("remediated_code")
    
    if getattr(user, 'id', None):
        scan = ScanResult(user_id=user.id, target=request.url, scan_type="DAST", issues_found=len(vulnerabilities))
        db.add(scan)
        db.commit()
    
    return {
        "status": "success",
        "scan_time_ms": int((time.time() - start_time) * 1000),
        "target": request.url,
        "issues_found": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
        "remediated_code": remediated_code
    }

@app.post("/api/scan/zip")
async def scan_zip(file: UploadFile = File(...), user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    start_time = time.time()
    vulnerabilities = []
    
    try:
        # 1. READ CONTENT & LOG SIZE
        raw_data = await file.read()
        print(f"[*] DEBUG: Received file: {file.filename}, Size: {len(raw_data)} bytes")
        
        if len(raw_data) == 0:
            raise HTTPException(status_code=400, detail="File content is empty or unreadable (0 bytes).")

        # 2. CRITICAL: RESET FILE POINTER FOR LIBS
        await file.seek(0)

        is_archive = False
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_input_path = os.path.join(temp_dir, "input_payload")
            with open(temp_input_path, "wb") as f:
                f.write(raw_data)

            # TRY ARCHIVE DETECTION & EXTRACTION
            if zipfile.is_zipfile(temp_input_path):
                try:
                    with zipfile.ZipFile(temp_input_path, 'r') as z_file:
                        z_file.extractall(temp_dir)
                    is_archive = True
                except:
                    pass
            
            # IF NOT ARCHIVE: Direct Code Analysis
            if not is_archive:
                try:
                    content = raw_data.decode('utf-8')
                    ext = os.path.splitext(file.filename)[1]
                    res = engine.scan_code(content, ext).get("vulnerabilities", [])
                    for item in res:
                        item["file_path"] = file.filename
                    vulnerabilities = res
                except UnicodeDecodeError:
                    raise HTTPException(status_code=400, detail="Unsupported format or invalid binary file.")

            # IF ARCHIVE: Walk and Scan Results (No extension limits)
            if is_archive:
                for root, _, fs in os.walk(temp_dir):
                    for f_name in fs:
                        f_path = os.path.join(root, f_name)
                        rel_p = os.path.relpath(f_path, temp_dir)
                        if rel_p == "input_payload": continue
                        
                        try:
                            # Attempt to read as text. If it fails, skip (likely binary).
                            with open(f_path, 'r', encoding='utf-8', errors='strict') as src:
                                text_content = src.read()
                                ext = os.path.splitext(f_name)[1]
                                vul = engine.scan_code(text_content, ext).get("vulnerabilities", [])
                                for v in vul:
                                    v["file_path"] = rel_p
                                vulnerabilities.extend(vul)
                        except (UnicodeDecodeError, PermissionError):
                            continue # Skip non-text or locked files

        if getattr(user, 'id', None):
            scan = ScanResult(user_id=user.id, target=file.filename, scan_type="Universal-SAST", issues_found=len(vulnerabilities))
            db.add(scan)
            db.commit()

        return {
            "status": "success",
            "target": file.filename,
            "issues_found": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
            "scan_time_ms": int((time.time() - start_time) * 1000)
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        print(f"[-] ERROR: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Analysis Failure: {str(e)}")
