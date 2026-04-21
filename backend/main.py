# backend/main.py

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import declarative_base, sessionmaker
from jose import jwt
from dotenv import load_dotenv
from groq import Groq
from reportlab.pdfgen import canvas
from datetime import datetime
import hashlib
import os

# --------------------------------------------------
# LOAD ENV
# --------------------------------------------------
load_dotenv()

# --------------------------------------------------
# APP
# --------------------------------------------------
app = FastAPI(
    title="AI Secure Software Developer Assistant",
    version="11.0.0"
)

# --------------------------------------------------
# CORS
# --------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://ai-secure-dev-assistant.vercel.app",
        "http://localhost:3000"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --------------------------------------------------
# DATABASE
# --------------------------------------------------
DATABASE_URL = "sqlite:///./users.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()

# --------------------------------------------------
# JWT
# --------------------------------------------------
SECRET_KEY = "supersecretkey"
ALGORITHM = "HS256"

# --------------------------------------------------
# AI
# --------------------------------------------------
client = Groq(
    api_key=os.getenv("GROQ_API_KEY")
)

MODEL_NAME = "llama-3.3-70b-versatile"

# --------------------------------------------------
# HASH FUNCTIONS
# --------------------------------------------------
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password, hashed):
    return hash_password(password) == hashed


# --------------------------------------------------
# TABLES
# --------------------------------------------------
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True)
    email = Column(String, unique=True)
    password = Column(String)


class ScanHistory(Base):
    __tablename__ = "history"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String)
    action = Column(String)
    content = Column(String)


Base.metadata.create_all(bind=engine)

# --------------------------------------------------
# REQUEST MODELS
# --------------------------------------------------
class SignupRequest(BaseModel):
    username: str
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class PromptRequest(BaseModel):
    prompt: str


class CodeRequest(BaseModel):
    code: str


class HistoryRequest(BaseModel):
    email: str
    action: str
    content: str


# --------------------------------------------------
# HOME
# --------------------------------------------------
@app.get("/")
def home():
    return {"message": "Backend Running Successfully"}


# --------------------------------------------------
# SIGNUP
# --------------------------------------------------
@app.post("/signup")
def signup(data: SignupRequest):
    db = SessionLocal()

    old_user = db.query(User).filter(
        User.email == data.email
    ).first()

    if old_user:
        db.close()
        raise HTTPException(
            status_code=400,
            detail="Email already exists"
        )

    new_user = User(
        username=data.username,
        email=data.email,
        password=hash_password(data.password)
    )

    db.add(new_user)
    db.commit()
    db.close()

    return {"message": "Signup successful"}


# --------------------------------------------------
# LOGIN
# --------------------------------------------------
@app.post("/login")
def login(data: LoginRequest):
    db = SessionLocal()

    user = db.query(User).filter(
        User.email == data.email
    ).first()

    if not user:
        db.close()
        raise HTTPException(
            status_code=400,
            detail="Email not found"
        )

    if not verify_password(data.password, user.password):
        db.close()
        raise HTTPException(
            status_code=400,
            detail="Wrong password"
        )

    token = jwt.encode(
        {"email": user.email},
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    db.close()

    return {
        "message": "Login successful",
        "token": token,
        "username": user.username,
        "email": user.email
    }


# --------------------------------------------------
# SAVE HISTORY
# --------------------------------------------------
@app.post("/save-history")
def save_history(data: HistoryRequest):
    db = SessionLocal()

    row = ScanHistory(
        email=data.email,
        action=data.action,
        content=data.content
    )

    db.add(row)
    db.commit()
    db.close()

    return {"message": "Saved"}


# --------------------------------------------------
# GET HISTORY
# --------------------------------------------------
@app.get("/history/{email}")
def get_history(email: str):
    db = SessionLocal()

    rows = db.query(ScanHistory).filter(
        ScanHistory.email == email
    ).all()

    result = []

    for r in rows:
        result.append({
            "action": r.action,
            "content": r.content
        })

    db.close()

    return result


# --------------------------------------------------
# GENERATE CODE
# --------------------------------------------------
@app.post("/generate-code")
def generate_code(data: PromptRequest):

    prompt = f"""
Generate secure production-ready Python code for:

{data.prompt}

Return only code.
"""

    response = client.chat.completions.create(
        model=MODEL_NAME,
        messages=[{"role": "user", "content": prompt}]
    )

    return {
        "code": response.choices[0].message.content
    }


# --------------------------------------------------
# SCAN SECURITY
# --------------------------------------------------
@app.post("/scan-security")
def scan_security(data: CodeRequest):

    code = data.code.lower()

    score = 95
    issues = []

    if "select * from" in code and "+" in code:
        score -= 45
        issues.append("Possible SQL Injection")

    if "password =" in code:
        score -= 25
        issues.append("Hardcoded Password")

    if "eval(" in code:
        score -= 50
        issues.append("Dangerous eval() Usage")

    if "os.system(" in code:
        score -= 35
        issues.append("Command Injection Risk")

    if "pickle.loads(" in code:
        score -= 30
        issues.append("Unsafe Deserialization Risk")

    if "input(" in code:
        score -= 10
        issues.append("Input Validation Missing")

    if "try:" not in code:
        score -= 5
        issues.append("Error Handling Missing")

    if score < 0:
        score = 0

    if score >= 80:
        risk = "Low"
    elif score >= 50:
        risk = "Medium"
    else:
        risk = "High"

    if not issues:
        issues.append("No major vulnerabilities found")

    report = f"Score: {score}\nRisk: {risk}\n\nIssues:\n"

    for item in issues:
        report += f"- {item}\n"

    return {
        "security_report": report
    }


# --------------------------------------------------
# FIX CODE
# --------------------------------------------------
@app.post("/fix-code")
def fix_code(data: CodeRequest):

    prompt = f"""
Rewrite this insecure code into secure production-ready code.

Explain improvements.

Code:
{data.code}
"""

    response = client.chat.completions.create(
        model=MODEL_NAME,
        messages=[{"role": "user", "content": prompt}]
    )

    return {
        "fixed_result": response.choices[0].message.content
    }


# --------------------------------------------------
# EXPLAIN CODE
# --------------------------------------------------
@app.post("/explain-code")
def explain_code(data: CodeRequest):

    prompt = f"""
Explain this code simply.

Include:
1. What it does
2. Logic
3. Issues
4. Improvements

Code:
{data.code}
"""

    response = client.chat.completions.create(
        model=MODEL_NAME,
        messages=[{"role": "user", "content": prompt}]
    )

    return {
        "explanation": response.choices[0].message.content
    }


# --------------------------------------------------
# HACKER MODE
# --------------------------------------------------
@app.post("/simulate-attack")
def simulate_attack(data: CodeRequest):

    prompt = f"""
Act like ethical hacker.

Analyze how this code can be attacked.

Return attack risks + fixes.

Code:
{data.code}
"""

    response = client.chat.completions.create(
        model=MODEL_NAME,
        messages=[{"role": "user", "content": prompt}]
    )

    return {
        "attack_report": response.choices[0].message.content
    }


# --------------------------------------------------
# PDF REPORT
# --------------------------------------------------
@app.get("/download-report/{username}")
def download_report(username: str):

    file_name = "security_report.pdf"

    c = canvas.Canvas(file_name)

    c.setFont("Helvetica-Bold", 18)
    c.drawString(160, 800, "AI DevSec Security Report")

    c.setFont("Helvetica", 12)
    c.drawString(50, 760, f"User: {username}")
    c.drawString(50, 740, f"Date: {datetime.now()}")

    text = c.beginText(50, 700)
    text.textLines("""
- Security analysis completed
- Vulnerabilities checked
- AI recommendations generated
- Secure development report
""")

    c.drawText(text)
    c.save()

    return FileResponse(
        path=file_name,
        filename=file_name,
        media_type="application/pdf"
    )