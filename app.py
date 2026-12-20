"""SafeLens web server. Run:  python app.py   then open http://127.0.0.1:5000"""
import os, time
from collections import defaultdict, deque
from flask import Flask, jsonify, request, send_from_directory
try:
    from dotenv import load_dotenv; load_dotenv()
except ImportError:
    pass
import engine

app = Flask(__name__, static_folder="static", static_url_path="")
_hits = defaultdict(deque)

def limited(ip, n=12, per=60):          # 12 analyses per minute per visitor
    q, now = _hits[ip], time.time()
    while q and now - q[0] > per: q.popleft()
    if len(q) >= n: return True
    q.append(now); return False

@app.get("/")
def home(): return send_from_directory("static", "index.html")

@app.get("/api/health")
def health(): return {"ok": True}

@app.post("/api/analyze")
def analyze():
    if limited(request.remote_addr): return jsonify(error="Too many requests. Wait a minute."), 429
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "")).strip()
    if not text: return jsonify(error="Nothing to analyze."), 400
    if len(text) > 30000: return jsonify(error="Input too long (30,000 characters max)."), 413
    return jsonify(engine.analyze(text, str(data.get("sender", "")).strip()[:200], live=True))

if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", 5000)))
