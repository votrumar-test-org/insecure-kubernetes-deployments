from flask import Flask, request, render_template, jsonify, redirect, url_for
import subprocess
import os
import sqlite3
import requests
from lxml import etree
import json
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.serving import run_simple

# Example hardcoded AWS credentials (sensitive data leakage)
aws_access_key_id = 'AKIA2JAPX77RGLB664VE'
aws_secret = 'v5xpjkWYoy45fGKFSMajSn+sqs22WI2niacX9yO5'

app = Flask(__name__)

# Get the script name from environment variable or default to empty string
SCRIPT_NAME = os.environ.get('SCRIPT_NAME', '')

# Determine if we're running locally
IS_LOCAL = os.environ.get('FLASK_ENV') == 'development'

# Set up paths relative to the app directory
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, 'data', 'tutorial.db')
UPLOADS_DIR = os.path.join(APP_DIR, 'data', 'uploads')

# Allowlist for outbound fetches. Extended via ALLOWED_FETCH_HOSTS env var.
_DEFAULT_ALLOWED_FETCH_HOSTS = {"example.com"}
ALLOWED_FETCH_HOSTS = _DEFAULT_ALLOWED_FETCH_HOSTS | {
    h.strip() for h in os.environ.get("ALLOWED_FETCH_HOSTS", "").split(",") if h.strip()
}

# Allowlist of outbound headers that can be user-controlled.
_ALLOWED_OUTBOUND_HEADER_NAMES = {"accept", "content-type", "user-agent"}


def _resolve_public_ip(hostname: str, port: int) -> str:
    try:
        addrinfos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("DNS resolution failed")

    for _family, _type, _proto, _canonname, sockaddr in addrinfos:
        ip_str = sockaddr[0]
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            continue
        return ip_str

    raise ValueError("Host not allowed")


def _pin_outbound_http_url(url: str):
    parsed = urlparse(url)

    # Avoid DNS rebinding/TOCTOU by pinning the request to a validated IP.
    if parsed.scheme != "http" or not parsed.hostname:
        raise ValueError("Invalid URL")

    if parsed.username or parsed.password:
        raise ValueError("Invalid URL")

    hostname = parsed.hostname
    if hostname in {"localhost"}:
        raise ValueError("Host not allowed")

    if hostname not in ALLOWED_FETCH_HOSTS:
        raise ValueError("Host not allowed")

    port = parsed.port or 80
    ip_str = _resolve_public_ip(hostname, port)

    pinned_netloc = f"{ip_str}:{port}" if port != 80 else ip_str
    pinned_url = parsed._replace(netloc=pinned_netloc).geturl()
    return pinned_url, {"Host": hostname}


def _filter_outbound_headers(headers: dict) -> dict:
    safe: dict = {}
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() in _ALLOWED_OUTBOUND_HEADER_NAMES:
            safe[k] = str(v)
    return safe

def init_db():
    # Create data and uploads directories if they don't exist
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    os.makedirs(UPLOADS_DIR, exist_ok=True)
    
    # Create database and tables if they don't exist
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        password TEXT NOT NULL
    )
    ''')
    
    # Insert some sample data if the table is empty
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO users (username, password) VALUES ('admin', 'admin123')")
        cursor.execute("INSERT INTO users (username, password) VALUES ('user1', 'password123')")
    
    conn.commit()
    conn.close()

# Initialize database when the app starts
init_db()

def get_form_action():
    if IS_LOCAL:
        return "/app/app/result"
    return f"{SCRIPT_NAME}/result"

@app.route('/')
def app_route():
    return render_template('index.html', script_name=SCRIPT_NAME, form_action=get_form_action())

@app.route('/result', methods=['POST'])
def result():
    output = ''
    # 1 - SQL Injection
    db = sqlite3.connect(DB_PATH)
    cursor = db.cursor()
    username = ''
    password = ''
    try:
        cursor.execute("SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (username, password))
    except:
        pass

    # 2 - Command Injection
    if 'command' in request.form:
        cmd = request.form['command']
        process = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.communicate()
        if process.returncode == 0:
            output = stdout.decode('utf-8')
        else:
            output = f"Error (Exit Code: {process.returncode}):\n{stderr.decode('utf-8')}"

    # 3 - File Upload with no restrictions, and path traversal
    elif 'file' in request.files:
        uploaded_file = request.files['file']
        uploaded_file.save(os.path.join(UPLOADS_DIR, uploaded_file.filename))
        output = f"File {uploaded_file.filename} uploaded successfully!"

    # 4 - SQL Injection via input
    elif 'sql' in request.form:
        sql = request.form['sql']
        try:
            # Execute the user's SQL query
            cursor.execute(sql)
            # Fetch all rows from the query result
            rows = cursor.fetchall()
            # Format the results for display
            if rows:
                output = "Results:\n" + "\n".join(str(row) for row in rows)
            else:
                output = "Query executed successfully, but no results found."
        except Exception as e:
            output = f"SQL Error: {e}"

    # 5 - Cross-Site Scripting (XSS)
    elif 'xss' in request.form:
        xss_input = request.form['xss']
        output = f"Reflected XSS result: {xss_input}"

    # 6 - XML External Entity (XXE) Injection
    elif 'xml' in request.form:
        xml_data = request.form['xml']
        try:
            # Use lxml to parse the XML data
            parser = etree.XMLParser(load_dtd=True, resolve_entities=True)
            tree = etree.fromstring(xml_data.encode(), parser)
            output = f"Parsed XML: {etree.tostring(tree, encoding='unicode')}"
        except Exception as e:
            output = f"XML Parsing Error: {e}"

    # 7 - Server-Side Request Forgery (SSRF)
    elif 'url' in request.form:
        url = request.form['url']
        try:
            # Get headers and data from form if provided
            headers = {}
            if 'headers' in request.form:
                headers = json.loads(request.form['headers'])
            
            data = None
            if 'data' in request.form:
                data = request.form['data']
            
            pinned_url, pinned_host_header = _pin_outbound_http_url(url)
            headers = _filter_outbound_headers(headers)
            pinned_headers = dict(pinned_host_header)
            pinned_headers.update(headers)

            # Use POST method and handle data
            # Use a Session with trust_env disabled so attacker-controlled URLs can't
            # trigger environment-based credential forwarding (e.g., .netrc / proxy).
            with requests.Session() as session:
                session.trust_env = False
                response = session.post(
                    pinned_url,
                    headers=pinned_headers,
                    data=data,
                    timeout=5,
                    allow_redirects=False,
                )
            output = f"SSRF Response: {response.text[:200]}"
        except Exception as e:
            output = f"SSRF Error: {e}"

    # 8 - SQL injection with parameter instead of whole query
    elif 'username' in request.form:
        username = request.form['username']
        try:
            # Vulnerable SQL query using string interpolation
            query = "SELECT password FROM users WHERE username = '{}'".format(username)
            cursor.execute(query)
            result = cursor.fetchone()
            if result:
                output = f"Password for {username}: {result[0]}"
            else:
                output = "User not found."
        except Exception as e:
            output = f"SQL Error: {e}"

    return render_template('result.html', output=output, script_name=SCRIPT_NAME)

# Mount the Flask app under /app
application = DispatcherMiddleware(Flask('dummy_app'), {
    '/app': app
})

if __name__ == '__main__':
    # Never expose the interactive debugger on a network interface.
    debug = os.environ.get('FLASK_DEBUG') == '1'
    host = '127.0.0.1' if debug else '0.0.0.0'
    run_simple(host, 8080, application, use_reloader=debug, use_debugger=debug)

