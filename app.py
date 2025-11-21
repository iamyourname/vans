# app.py
import os
from fastapi import FastAPI, HTTPException, Depends, status
from pydantic import BaseModel
from passlib.context import CryptContext
import jwt
import time
import qrcode
import io
import base64
from databases import Database
from wg_utils import generate_keypair, make_peer_config
from models import users, peers, metadata
from sqlalchemy import create_engine

# --- config (загрузите из .env в реальном проекте) ---
SECRET = os.getenv("JWT_SECRET", "change-me-very-secret")
JWT_ALGO = "HS256"
SERVER_PUBLIC_KEY = os.getenv("WG_SERVER_PUBLIC_KEY", "")  # заполните после генерации
SERVER_ENDPOINT = os.getenv("WG_ENDPOINT", "vpn.example.com")
SERVER_LISTEN_PORT = os.getenv("WG_PORT", "51820")
SERVER_INTERNAL_NET = os.getenv("WG_INTERNAL_NET", "10.10.10.1/24")  # server address
DNS = os.getenv("WG_DNS", "1.1.1.1")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vpn.db")

pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
app = FastAPI(title="WireGuard Config Service")

# DB init (simple)
database = Database(DATABASE_URL)
engine = create_engine(DATABASE_URL)
metadata.create_all(engine)

# --- Pydantic models ---
class UserCreate(BaseModel):
    username: str
    password: str

class LoginData(BaseModel):
    username: str
    password: str

class PeerCreate(BaseModel):
    name: str
    address: str = None  # optional, assigned automatically if not provided

def create_access_token(data: dict, expires_in: int = 3600):
    payload = data.copy()
    payload.update({"exp": time.time() + expires_in})
    return jwt.encode(payload, SECRET, algorithm=JWT_ALGO)

async def get_current_user(token: str = Depends(lambda: None)):
    # NOTE: for brevity, token extraction from header is omitted; use fastapi.security in prod.
    raise HTTPException(status_code=400, detail="Unauthorized - implement dependency with OAuth2PasswordBearer")

# For demo, we'll implement simple endpoints without full dependency injection for JWT
@app.on_event("startup")
async def startup():
    await database.connect()

@app.on_event("shutdown")
async def shutdown():
    await database.disconnect()

@app.post("/api/register")
async def register(u: UserCreate):
    query = users.select().where(users.c.username == u.username)
    existing = await database.fetch_one(query)
    if existing:
        raise HTTPException(status_code=400, detail="User exists")
    pwd = pwd_ctx.hash(u.password)
    query = users.insert().values(username=u.username, password_hash=pwd)
    user_id = await database.execute(query)
    token = create_access_token({"sub": u.username, "id": user_id})
    return {"id": user_id, "token": token}

@app.post("/api/login")
async def login(data: LoginData):
    row = await database.fetch_one(users.select().where(users.c.username == data.username))
    if not row or not pwd_ctx.verify(data.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": data.username, "id": row["id"]})
    return {"token": token}

# --- Very simple token dependency for demo ---
from fastapi import Header
async def token_user(x_token: str = Header(...)):
    try:
        payload = jwt.decode(x_token, SECRET, algorithms=[JWT_ALGO])
    except Exception as e:
        raise HTTPException(status_code=401, detail=str(e))
    user = await database.fetch_one(users.select().where(users.c.id == payload["id"]))
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

@app.post("/api/peers")
async def create_peer(p: PeerCreate, user = Depends(token_user)):
    # generate keypair
    priv, pub = generate_keypair()
    # choose IP address (very naive: assign .2+.n)
    # in prod: keep allocated pool, avoid collisions; use DB and subnet manager
    existing_count = await database.fetch_val(peers.count().where(peers.c.user_id == user["id"]))
    host_last = 2 + existing_count
    address = p.address or f"10.10.10.{host_last}/32"
    query = peers.insert().values(user_id=user["id"], name=p.name,
                                  private_key=priv, public_key=pub, address=address)
    peer_id = await database.execute(query)
    return {"peer_id": peer_id, "address": address}

@app.get("/api/peers/{peer_id}/config")
async def get_peer_config(peer_id: int, user = Depends(token_user)):
    row = await database.fetch_one(peers.select().where(peers.c.id == peer_id).where(peers.c.user_id == user["id"]))
    if not row:
        raise HTTPException(status_code=404, detail="Peer not found")
    client_priv = row["private_key"]
    client_pub = row["public_key"]
    # server pub must be provided in env (after wg genkey/pubkey)
    if not SERVER_PUBLIC_KEY:
        raise HTTPException(status_code=500, detail="Server public key not configured")
    config_text = make_peer_config(client_priv, client_pub,
                                   SERVER_PUBLIC_KEY, SERVER_ENDPOINT,
                                   server_allowed_ips=row["allowed_ips"],
                                   client_addr=row["address"],
                                   listen_port=SERVER_LISTEN_PORT,
                                   dns=DNS)
    return {"config": config_text}

@app.get("/api/peers/{peer_id}/qr")
async def get_peer_qr(peer_id: int, user = Depends(token_user)):
    res = await get_peer_config(peer_id, user)
    cfg = res["config"]
    qr = qrcode.make(cfg)
    buf = io.BytesIO()
    qr.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode()
    return {"qr_png_base64": b64}
