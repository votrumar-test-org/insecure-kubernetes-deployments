from fastapi import FastAPI, HTTPException, Header, Request
from typing import Optional
from models import VideoGame, User
from database import video_games, users
import sqlite3
import os
import logging
import ipaddress
import socket
from urllib.parse import urlparse

import requests
from fastapi.responses import RedirectResponse
from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize the SQLite database
    if not os.path.exists('videogames.db'):
        conn = sqlite3.connect('videogames.db')
        cursor = conn.cursor()
        # Create table
        cursor.execute('''
            CREATE TABLE video_games (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                developer TEXT NOT NULL,
                publisher TEXT NOT NULL,
                year_published INTEGER NOT NULL,
                sales INTEGER NOT NULL
            )
        ''')
        # Insert data
        for game in video_games:
            cursor.execute('''
                INSERT INTO video_games (id, title, developer, publisher, year_published, sales)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (game.id, game.title, game.developer, game.publisher, game.year_published, game.sales))
        conn.commit()
        conn.close()
    yield

app = FastAPI(
    title="Intentionally Insecure Video Game API",
    description="An API designed for security education, demonstrating common vulnerabilities.",
    version="1.0.0",
    contact={
        "name": "Your Name",
        "email": "your.email@example.com",
    },
    root_path="/api",
    docs_url="/",
    redoc_url="/redoc",
    lifespan=lifespan
)

# Allowlist for outbound fetches. Extended via ALLOWED_FETCH_HOSTS env var.
_DEFAULT_ALLOWED_FETCH_HOSTS = {"example.com"}
ALLOWED_FETCH_HOSTS = _DEFAULT_ALLOWED_FETCH_HOSTS | {
    h.strip()
    for h in os.environ.get("ALLOWED_FETCH_HOSTS", "").split(",")
    if h.strip()
}


def _resolve_public_ip(hostname: str, port: int) -> str:
    try:
        addrinfos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="DNS resolution failed")

    for _family, _type, _proto, _canonname, sockaddr in addrinfos:
        ip_str = sockaddr[0]
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            continue
        return ip_str

    raise HTTPException(status_code=403, detail="Host not allowed")


def _pin_outbound_http_url(url: str) -> tuple[str, dict]:
    parsed = urlparse(url)

    # Avoid DNS rebinding/TOCTOU by pinning the request to a validated IP.
    if parsed.scheme != "http" or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Invalid URL")

    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="Invalid URL")

    hostname = parsed.hostname
    if hostname in {"localhost"}:
        raise HTTPException(status_code=403, detail="Host not allowed")

    if hostname not in ALLOWED_FETCH_HOSTS:
        raise HTTPException(status_code=403, detail="Host not allowed")

    port = parsed.port or 80
    ip_str = _resolve_public_ip(hostname, port)

    pinned_netloc = f"{ip_str}:{port}" if port != 80 else ip_str
    pinned_url = parsed._replace(netloc=pinned_netloc).geturl()
    return pinned_url, {"Host": hostname}


# Public endpoint to get basic video game info
@app.get("/games")
def get_games():
    return video_games

# Vulnerable endpoint: No authentication required to get sensitive sales data
@app.get("/games/{game_id}/sales")
def get_game_sales(game_id: int):
    # Vulnerability: No authentication or authorization checks (API1:2019 - Broken Object Level Authorization)
    for game in video_games:
        if game.id == game_id:
            return {"title": game.title, "sales": game.sales}
    raise HTTPException(status_code=404, detail="Game not found")

# Vulnerable endpoint: Weak authentication and improper authorization
@app.post("/games")
def add_game(game: VideoGame, Authorization: Optional[str] = Header(None)):
    # Vulnerability: Token sent in Authorization header without proper validation (API2:2019 - Broken Authentication)
    if not Authorization:
        raise HTTPException(status_code=401, detail="Authorization header required")

    # Extract Bearer token
    if not Authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid Authorization header format")
    token = Authorization.split(" ")[1]

    # Vulnerability: Insecure token handling and authorization (API5:2019 - Broken Function Level Authorization)
    for user in users:
        if user.token == token:
            if user.is_admin:
                video_games.append(game)
                return {"message": "Game added"}
            else:
                raise HTTPException(status_code=403, detail="Not authorized")
    raise HTTPException(status_code=401, detail="Invalid token")

# Vulnerable endpoint: Exposes sensitive user data
@app.get("/users")
def get_users():
    # Vulnerability: Exposes tokens and admin status (API3:2019 - Excessive Data Exposure)
    return users

# Additional vulnerable endpoint: No rate limiting implemented
@app.post("/login")
def login(username: str):
    # Vulnerability: No rate limiting allows brute-force attacks (API4:2019 - Lack of Resources & Rate Limiting)
    for user in users:
        if user.username == username:
            return {"token": user.token}
    raise HTTPException(status_code=404, detail="User not found")

# Additional vulnerable endpoint: Mass assignment
@app.put("/games/{game_id}")
def update_game(game_id: int, updated_game: VideoGame):
    # Vulnerability: Mass assignment allows overwriting of unintended fields (API6:2019 - Mass Assignment)
    for i, game in enumerate(video_games):
        if game.id == game_id:
            video_games[i] = updated_game
            return {"message": "Game updated"}
    raise HTTPException(status_code=404, detail="Game not found")

# Additional vulnerable endpoint: SQL Injection
@app.get("/search")
def search_games(query: str):
    # Vulnerability: User input is not sanitized (API8:2019 - Injection)
    conn = sqlite3.connect('videogames.db')
    cursor = conn.cursor()
    try:
        sql_query = f"SELECT * FROM video_games WHERE title = '{query}'"
        cursor.execute(sql_query)
        rows = cursor.fetchall()
    except Exception as e:
        # Return the exception message for educational purposes (not recommended in production)
        return {"error": str(e)}
    finally:
        conn.close()
    # Convert rows to list of dictionaries
    results = []
    for row in rows:
        results.append({
            "id": row[0],
            "title": row[1],
            "developer": row[2],
            "publisher": row[3],
            "year_published": row[4],
            "sales": row[5],
        })
    return results

# Additional vulnerable endpoint: Improper assets management
@app.get("/env")
def get_env():
    # Vulnerability: Sensitive files are exposed (API9:2019 - Improper Assets Management)
    return {"SECRET_KEY": "supersecretkey"}

# Additional vulnerable endpoint: Insufficient logging and monitoring
@app.post("/admin/delete_game")
def delete_game(game_id: int, Authorization: Optional[str] = Header(None)):
    # Vulnerability: Actions are not logged (API10:2019 - Insufficient Logging & Monitoring)
    if not Authorization:
        raise HTTPException(status_code=401, detail="Authorization header required")

    # Extract Bearer token
    if not Authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid Authorization header format")
    token = Authorization.split(" ")[1]

    for user in users:
        if user.token == token and user.is_admin:
            for i, game in enumerate(video_games):
                if game.id == game_id:
                    deleted_game = video_games.pop(i)
                    # No logging of the deletion action
                    return {"message": f"Game '{deleted_game.title}' deleted"}
            raise HTTPException(status_code=404, detail="Game not found")
    raise HTTPException(status_code=403, detail="Not authorized")

@app.post("/feedback")
def submit_feedback(feedback: str):
    # Vulnerability: User input is not sanitized before rendering (API7:2019 - Security Misconfiguration)
    response = HTMLResponse(content=f"<html><body><h1>Feedback Received</h1><p>{feedback}</p></body></html>")
    return response

# Additional vulnerable endpoint: Insecure Direct Object References (IDOR)
@app.get("/user_profile")
def get_user_profile(user_id: int):
    # Vulnerability: No authorization checks (API1:2019 - Broken Object Level Authorization)
    for user in users:
        if user.username == f"user{user_id}":
            return user
    raise HTTPException(status_code=404, detail="User not found")

# Additional vulnerable endpoint: Cross-Site Request Forgery (CSRF)
@app.post("/update_profile")
def update_profile(username: str, email: str, Authorization: Optional[str] = Header(None)):
    # Vulnerability: No CSRF protection (API5:2019 - Broken Function Level Authorization)
    if not Authorization:
        raise HTTPException(status_code=401, detail="Authorization header required")
    # Extract Bearer token
    if not Authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid Authorization header format")
    token = Authorization.split(" ")[1]
    # Simulate updating user profile
    for user in users:
        if user.token == token:
            user.username = username
            user.email = email  # Assuming 'email' field exists in User model
            return {"message": "Profile updated"}
    raise HTTPException(status_code=401, detail="Invalid token")

# Additional vulnerable endpoint: Server-Side Request Forgery (SSRF)
@app.get("/fetch_url")
def fetch_url_content(url: str):
    # Note: This endpoint is intentionally present for security education, but it
    # must not allow arbitrary internal/metadata network access.
    pinned_url, pinned_headers = _pin_outbound_http_url(url)

    logger = logging.getLogger(__name__)

    try:
        # Use a Session with trust_env disabled so attacker-controlled URLs can't
        # trigger environment-based credential forwarding (e.g., .netrc / proxy).
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(
                pinned_url,
                headers=pinned_headers,
                timeout=5,
                allow_redirects=False,
            )
        return {"content": response.text[:200]}
    except requests.RequestException:
        logger.exception("fetch_url failed")
        raise HTTPException(status_code=502, detail="Upstream fetch failed")

# Additional vulnerable endpoint: Unvalidated Redirects and Forwards
@app.get("/redirect")
def unsafe_redirect(next: str):
    # Vulnerability: Unvalidated redirect (API10:2019 - Unsafe Consumption of APIs)
    return RedirectResponse(url=next)
