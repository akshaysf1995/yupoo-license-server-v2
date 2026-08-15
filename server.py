import os
import secrets
import string
import psycopg2
import psycopg2.extras
from flask import Flask, request, jsonify
from functools import wraps

app = Flask(__name__)

# ── CONFIG ─────────────────────────────────────────────────────
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "axay1234")  # change this!

# Persistent Postgres connection string (Neon/Supabase/etc). Required —
# licenses live here instead of on Render's ephemeral container disk,
# which was wiping the whole licenses table on every spin-down/redeploy.
DATABASE_URL = os.environ["DATABASE_URL"]

# ── DATABASE ────────────────────────────────────────────────────
def get_db():
    return psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)

def query(sql, params=(), fetchone=False, fetchall=False):
    conn = get_db()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                if fetchone:
                    return cur.fetchone()
                if fetchall:
                    return cur.fetchall()
    finally:
        conn.close()

def serialize_row(row):
    row = dict(row)
    for field in ("created_at", "activated_at"):
        if row.get(field) is not None:
            row[field] = row[field].strftime("%Y-%m-%d %H:%M:%S")
    return row

def init_db():
    query("""
        CREATE TABLE IF NOT EXISTS licenses (
            key          TEXT PRIMARY KEY,
            hardware_id  TEXT DEFAULT NULL,
            status       TEXT DEFAULT 'active',
            buyer_name   TEXT DEFAULT '',
            buyer_email  TEXT DEFAULT '',
            created_at   TIMESTAMP DEFAULT (NOW() AT TIME ZONE 'utc'),
            activated_at TIMESTAMP DEFAULT NULL,
            notes        TEXT DEFAULT ''
        )
    """)
    print("Database ready.")

init_db()

# ── HELPERS ─────────────────────────────────────────────────────
def generate_key():
    """Generate key like AXAY-X7K2-9QLP-M3NB"""
    chars = string.ascii_uppercase + string.digits
    parts = [''.join(secrets.choice(chars) for _ in range(4)) for _ in range(4)]
    return 'AXAY-' + '-'.join(parts[1:])

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        pwd = request.headers.get("X-Admin-Password") or request.args.get("pwd")
        if pwd != ADMIN_PASSWORD:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated

# ── PUBLIC API (called by the EXE) ──────────────────────────────

@app.route("/api/verify", methods=["POST"])
def verify():
    """
    Called by app on every launch.
    Body: { "key": "AXAY-XXXX-XXXX-XXXX", "hardware_id": "abc123" }
    """
    data = request.json or {}
    key = (data.get("key") or "").strip().upper()
    hw_id = (data.get("hardware_id") or "").strip()

    if not key or not hw_id:
        return jsonify({"valid": False, "reason": "Missing key or hardware ID"}), 400

    row = query("SELECT * FROM licenses WHERE key = %s", (key,), fetchone=True)

    if not row:
        return jsonify({"valid": False, "reason": "Invalid license key. Please check and try again."})

    if row["status"] == "revoked":
        return jsonify({"valid": False, "reason": "This license has been revoked. Contact Axay on WhatsApp: +91 95886 52756"})

    if row["status"] == "banned":
        return jsonify({"valid": False, "reason": "This license has been banned for misuse. Contact Axay on WhatsApp: +91 95886 52756"})

    # First activation — lock to this hardware
    if row["hardware_id"] is None:
        query("""
            UPDATE licenses
            SET hardware_id = %s, activated_at = (NOW() AT TIME ZONE 'utc'), status = 'active'
            WHERE key = %s
        """, (hw_id, key))
        return jsonify({"valid": True, "message": "License activated successfully!"})

    # Already activated — check hardware matches
    if row["hardware_id"] == hw_id:
        return jsonify({"valid": True, "message": "Welcome back!"})
    else:
        return jsonify({
            "valid": False,
            "reason": "This license is already activated on another device.\nContact Axay on WhatsApp: +91 95886 52756"
        })


# ── ADMIN API ───────────────────────────────────────────────────

@app.route("/admin/generate", methods=["POST"])
@admin_required
def generate():
    """Generate one or more license keys."""
    data = request.json or {}
    count = int(data.get("count", 1))
    buyer_name = data.get("buyer_name", "")
    buyer_email = data.get("buyer_email", "")
    notes = data.get("notes", "")

    keys = []
    for _ in range(count):
        key = generate_key()
        # Ensure unique
        while query("SELECT 1 FROM licenses WHERE key=%s", (key,), fetchone=True):
            key = generate_key()
        query("""
            INSERT INTO licenses (key, buyer_name, buyer_email, notes)
            VALUES (%s, %s, %s, %s)
        """, (key, buyer_name, buyer_email, notes))
        keys.append(key)

    return jsonify({"keys": keys})


@app.route("/admin/revoke", methods=["POST"])
@admin_required
def revoke():
    """Revoke a license key."""
    key = (request.json or {}).get("key", "").upper()
    query("UPDATE licenses SET status='revoked' WHERE key=%s", (key,))
    return jsonify({"success": True, "key": key})


@app.route("/admin/reset", methods=["POST"])
@admin_required
def reset():
    """Reset hardware lock — allows buyer to activate on new PC."""
    key = (request.json or {}).get("key", "").upper()
    query("UPDATE licenses SET hardware_id=NULL, activated_at=NULL WHERE key=%s", (key,))
    return jsonify({"success": True, "message": f"Hardware reset for {key}"})


@app.route("/admin/list", methods=["GET"])
@admin_required
def list_licenses():
    """List all licenses."""
    rows = query("SELECT * FROM licenses ORDER BY created_at DESC", fetchall=True)
    return jsonify([serialize_row(r) for r in rows])


# ── ADMIN DASHBOARD (Web UI) ────────────────────────────────────

ADMIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Yupoo Downloader — License Admin</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',sans-serif;background:#0a0a12;color:#e0e0f0;min-height:100vh;padding:2rem}
  h1{font-size:1.6rem;font-weight:700;margin-bottom:2rem;color:#a78bfa}
  .card{background:#13131f;border:1px solid #1e1e30;border-radius:12px;padding:1.5rem;margin-bottom:1.5rem}
  .card h2{font-size:1rem;font-weight:600;margin-bottom:1rem;color:#7c6fd0}
  input,select{background:#0f0f1a;border:1px solid #2a2a40;border-radius:8px;padding:.6rem 1rem;color:#e0e0f0;font-size:.9rem;width:100%;margin-bottom:.75rem}
  .row{display:flex;gap:.75rem;flex-wrap:wrap}
  .row input{flex:1;min-width:150px}
  button{padding:.65rem 1.4rem;border:none;border-radius:8px;font-weight:600;cursor:pointer;font-size:.88rem;transition:all .2s}
  .btn-gen{background:#6c47ff;color:#fff}
  .btn-gen:hover{background:#5a3be0}
  .btn-rev{background:#dc2626;color:#fff}
  .btn-rst{background:#0891b2;color:#fff}
  .btn-rev:hover{background:#b91c1c}
  .btn-rst:hover{background:#0670a0}
  .keys-out{margin-top:1rem;background:#0a0a12;border-radius:8px;padding:1rem;font-family:monospace;font-size:.95rem;color:#4ade80;min-height:2rem;word-break:break-all}
  table{width:100%;border-collapse:collapse;font-size:.82rem}
  th{text-align:left;padding:.5rem .75rem;color:#666;border-bottom:1px solid #1e1e30;font-weight:500}
  td{padding:.5rem .75rem;border-bottom:1px solid #13131f;vertical-align:middle}
  tr:hover td{background:#0f0f18}
  .badge{display:inline-block;padding:.2rem .6rem;border-radius:20px;font-size:.72rem;font-weight:600}
  .badge.active{background:#0d2d0d;color:#4ade80;border:1px solid #166534}
  .badge.revoked{background:#2d0d0d;color:#f87171;border:1px solid #7f1d1d}
  .badge.banned{background:#2d1a0d;color:#fb923c;border:1px solid #92400e}
  .badge.locked{background:#0d1a2d;color:#60a5fa;border:1px solid #1e40af}
  .msg{padding:.75rem 1rem;border-radius:8px;margin-top:.75rem;font-size:.85rem}
  .msg.ok{background:#0d2d0d;color:#4ade80;border:1px solid #166534}
  .msg.err{background:#2d0d0d;color:#f87171;border:1px solid #7f1d1d}
</style>
</head>
<body>
<h1>⚡ Yupoo Downloader — License Manager</h1>

<div class="card">
  <h2>🔑 Generate License Keys</h2>
  <div class="row">
    <input id="buyerName" placeholder="Buyer Name (optional)"/>
    <input id="buyerEmail" placeholder="Buyer Email (optional)"/>
  </div>
  <div class="row">
    <input id="notes" placeholder="Notes (e.g. Order #123)"/>
    <input id="count" type="number" value="1" min="1" max="50" placeholder="Count" style="max-width:100px"/>
  </div>
  <button class="btn-gen" onclick="generateKeys()">Generate Keys</button>
  <div class="keys-out" id="keysOut">Keys will appear here...</div>
</div>

<div class="card">
  <h2>🚫 Revoke / Reset Key</h2>
  <div class="row">
    <input id="actionKey" placeholder="AXAY-XXXX-XXXX-XXXX"/>
    <button class="btn-rev" onclick="revokeKey()">Revoke</button>
    <button class="btn-rst" onclick="resetKey()">Reset Hardware</button>
  </div>
  <div id="actionMsg"></div>
</div>

<div class="card">
  <h2>📋 All Licenses</h2>
  <button class="btn-gen" onclick="loadLicenses()" style="margin-bottom:1rem">🔄 Refresh</button>
  <div style="overflow-x:auto">
  <table id="licenseTable">
    <thead><tr>
      <th>Key</th><th>Status</th><th>Buyer</th><th>Hardware Locked</th><th>Activated</th><th>Created</th><th>Notes</th>
    </tr></thead>
    <tbody id="licenseBody"><tr><td colspan="7" style="color:#666;text-align:center;padding:2rem">Click Refresh to load</td></tr></tbody>
  </table>
  </div>
</div>

<script>
const PWD = prompt("Enter admin password:") || "";

async function api(path, method="GET", body=null) {
  const res = await fetch(path, {
    method,
    headers: {"Content-Type":"application/json","X-Admin-Password": PWD},
    body: body ? JSON.stringify(body) : null
  });
  return res.json();
}

async function generateKeys() {
  const data = await api("/admin/generate", "POST", {
    buyer_name: document.getElementById("buyerName").value,
    buyer_email: document.getElementById("buyerEmail").value,
    notes: document.getElementById("notes").value,
    count: parseInt(document.getElementById("count").value) || 1
  });
  if (data.keys) {
    document.getElementById("keysOut").textContent = data.keys.join("\\n");
    loadLicenses();
  } else {
    document.getElementById("keysOut").textContent = "Error: " + (data.error || "Unknown");
  }
}

async function revokeKey() {
  const key = document.getElementById("actionKey").value.trim().toUpperCase();
  if (!key) return;
  const data = await api("/admin/revoke", "POST", {key});
  showMsg(data.success ? `✅ Revoked: ${key}` : "❌ " + data.error, data.success);
  loadLicenses();
}

async function resetKey() {
  const key = document.getElementById("actionKey").value.trim().toUpperCase();
  if (!key) return;
  const data = await api("/admin/reset", "POST", {key});
  showMsg(data.success ? `✅ Hardware reset for: ${key}` : "❌ " + data.error, data.success);
  loadLicenses();
}

function showMsg(text, ok) {
  const el = document.getElementById("actionMsg");
  el.innerHTML = `<div class="msg ${ok?'ok':'err'}">${text}</div>`;
  setTimeout(() => el.innerHTML = "", 4000);
}

async function loadLicenses() {
  const data = await api("/admin/list");
  if (!Array.isArray(data)) return;
  const tbody = document.getElementById("licenseBody");
  if (data.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" style="color:#666;text-align:center;padding:2rem">No licenses yet</td></tr>';
    return;
  }
  tbody.innerHTML = data.map(r => `
    <tr>
      <td style="font-family:monospace;color:#a78bfa">${r.key}</td>
      <td><span class="badge ${r.status}">${r.status}</span>${r.hardware_id ? ' <span class="badge locked">locked</span>' : ''}</td>
      <td>${r.buyer_name || '-'}<br/><span style="color:#555;font-size:.75rem">${r.buyer_email || ''}</span></td>
      <td style="font-family:monospace;font-size:.75rem;color:#666">${r.hardware_id ? r.hardware_id.substring(0,20)+'...' : '<span style="color:#444">Not activated</span>'}</td>
      <td style="color:#666;font-size:.75rem">${r.activated_at || '-'}</td>
      <td style="color:#666;font-size:.75rem">${r.created_at}</td>
      <td style="color:#666">${r.notes || '-'}</td>
    </tr>
  `).join('');
}
</script>
</body>
</html>"""

@app.route("/admin")
def admin_dashboard():
    pwd = request.args.get("pwd", "")
    if pwd != ADMIN_PASSWORD:
        return """
        <html><body style="background:#0a0a12;color:#e0e0f0;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;flex-direction:column;gap:1rem">
        <h2 style="color:#a78bfa">License Admin</h2>
        <form method="get">
          <input name="pwd" type="password" placeholder="Admin password"
            style="background:#13131f;border:1px solid #2a2a40;border-radius:8px;padding:.6rem 1rem;color:#fff;font-size:1rem"/>
          <button type="submit" style="background:#6c47ff;color:#fff;border:none;border-radius:8px;padding:.6rem 1.2rem;cursor:pointer;font-weight:600;margin-left:.5rem">Login</button>
        </form>
        </body></html>
        """
    return ADMIN_HTML

@app.route("/")
def index():
    return jsonify({"status": "Yupoo License Server running", "version": "1.0"})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5050))
    print(f"License server running on port {port}")
    app.run(host="0.0.0.0", port=port, debug=False)
