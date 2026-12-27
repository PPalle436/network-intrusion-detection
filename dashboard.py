"""Flask dashboard for logged IDS events."""
from flask import Flask, jsonify
import store
app=Flask(__name__)
@app.route("/")
def index(): return "<h1>IDS Alerts</h1><pre id=a></pre><script>fetch(/api/alerts).then(r=>r.json()).then(d=>a.textContent=JSON.stringify(d,null,2))</script>".replace("/api/alerts", chr(39)+"/api/alerts"+chr(39))
@app.route("/api/alerts")
def alerts(): return jsonify(store.recent(store.init()))
if __name__=="__main__": app.run(port=5000)
