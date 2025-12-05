from typing import Optional
from urllib.request import Request

import app
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError
from pydantic import BaseModel, Field, EmailStr
from datetime import datetime, timedelta
import jwt
from fastapi.responses import JSONResponse
from pymongo import MongoClient
from passlib.context import CryptContext
from fastapi import FastAPI
from fastapi.security import HTTPBearer

# Add this security scheme for Swagger UI
from fastapi.openapi.utils import get_openapi

bearer_scheme = HTTPBearer()
def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema

    openapi_schema = get_openapi(
        title="FastAPI Auth API",
        version="1.0.0",
        description="API with JWT Bearer Authentication",
        routes=app.routes,
    )

    # Add Bearer auth globally
    openapi_schema["components"]["securitySchemes"] = {
        "BearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT"
        }
    }

    # Apply to all routes
    for path in openapi_schema["paths"]:
        for method in openapi_schema["paths"][path]:
            openapi_schema["paths"][path][method]["security"] = [{"BearerAuth": []}]

    app.openapi_schema = openapi_schema
    return app.openapi_schema


# Apply the custom OpenAPI schema
app.openapi = custom_openapi


# CONFIG
SECRET_KEY = "MY_SECRET_KEY"
ALGO = "HS256"
TOKEN_EXPIRE_MIN = 60

app = FastAPI(title="FastAPI Auth System")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

PUBLIC_ROUTES = {
    "/register",
    "/login",
    "/docs",
    "/openapi.json",
    "/redoc",
    "/favicon.ico",
}

PUBLIC_PREFIXES = ("/docs", "/redoc", "/static", "/openapi.json")


@app.middleware("http")
async def auth_middleware(request: Request, call_next, ALGORITHM=None):
    path = request.url.path

    # Allow OPTIONS requests
    if request.method == "OPTIONS":
        return await call_next(request)

    # Public routes
    if path in PUBLIC_ROUTES or path.startswith(PUBLIC_PREFIXES):
        return await call_next(request)

    # Read Authorization header
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return JSONResponse(
            {"detail": "Missing or invalid Authorization header"},
            status_code=401
        )

    token = auth_header.split(" ", 1)[1]

    # Validate token
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")

        if not username:
            return JSONResponse({"detail": "Invalid token payload"}, status_code=401)

        request.state.user = username

    except JWTError:
        return JSONResponse({"detail": "Invalid or expired token"}, status_code=401)

    # IMPORTANT: Always return the next middleware or route
    response = await call_next(request)
    return response


# DATABASE
client = MongoClient("mongodb://localhost:27017")
db = client["FastAPI_DB"]

class User(BaseModel):
    id: Optional[str] = Field(default=None, alias="_id")
    username: str
    password: str
    phone_number: str
    email: EmailStr
    created_at: datetime = datetime.utcnow()
    updated_at: datetime = datetime.utcnow()



class AuthToken(BaseModel):
    id: Optional[str] = Field(default=None, alias="_id")
    user_id: str
    access_token: str
    refresh_token: str
    expires_at: datetime
    created_at: datetime = datetime.utcnow()
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None

# MODELS
class RegisterUser(BaseModel):
    username: str
    password: str
    email: str = Field(..., pattern=r".+@.+\..+")
    first_name: str
    last_name: str
    phone: str


class LoginUser(BaseModel):
    username: str
    password: str

# UTILS
def create_jwt(username: str, token_collection=None):
    data = {
        "sub": username,
        "exp": datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MIN)
    }
    token = jwt.encode(data, SECRET_KEY, algorithm=ALGO)

    # Save token in auth_tokens table
    token_collection.insert_one({
        "username": username,
        "token": token,
        "created_at": datetime.utcnow()
    })

    return token

def verify_jwt(token: str):
    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGO])
        return decoded["sub"]
    except:
        raise HTTPException(401, "Invalid or expired token")


# PROTECTED ROUTE
def get_current_user(token: str = Depends(oauth2_scheme), user_collection=None):
    username = verify_jwt(token)
    user = user_collection.find_one({"username": username})
    if not user:
        raise HTTPException(404, "User not found")
    return user

# ROUTES
@app.post("/register")
def register_user(data: RegisterUser, user_collection=None):
    if user_collection.find_one({"username": data.username}):
        raise HTTPException(400, "Username already exists")

    hashed = pwd_context.hash(data.password)

    user_collection.insert_one({
        "username": data.username,
        "password": hashed,
        "email": data.email,
        "first_name": data.first_name,
        "last_name": data.last_name,
        "phone": data.phone,
        "created_at": datetime.utcnow()
    })

    return {"message": "User registered successfully"}

@app.post("/login")
def login_user(data: LoginUser, user_collection=None):
    user = user_collection.find_one({"username": data.username})

    if not user:
        raise HTTPException(400, "Invalid username or password")

    if not pwd_context.verify(data.password, user["password"]):
        raise HTTPException(400, "Invalid username or password")

    token = create_jwt(data.username)
    return {"access_token": token, "token_type": "bearer"}

@app.get("/profile")
def get_profile(user = Depends(get_current_user)):
    return {
        "username": user["username"],
        "email": user["email"],
        "name": user["first_name"] + " " + user["last_name"],
        "phone": user["phone"]
    }
