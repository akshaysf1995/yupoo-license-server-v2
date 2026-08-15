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
    for field in ("created_at", "activated_at", "last_seen_at"):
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
    # Migrations for columns added after the table already existed in production.
    query("ALTER TABLE licenses ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMP DEFAULT NULL")
    query("ALTER TABLE licenses ADD COLUMN IF NOT EXISTS verify_count INTEGER DEFAULT 0")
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
            SET hardware_id = %s, activated_at = (NOW() AT TIME ZONE 'utc'),
                status = 'active', last_seen_at = (NOW() AT TIME ZONE 'utc'),
                verify_count = verify_count + 1
            WHERE key = %s
        """, (hw_id, key))
        return jsonify({"valid": True, "message": "License activated successfully!"})

    # Already activated — check hardware matches
    if row["hardware_id"] == hw_id:
        query("""
            UPDATE licenses
            SET last_seen_at = (NOW() AT TIME ZONE 'utc'), verify_count = verify_count + 1
            WHERE key = %s
        """, (key,))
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
  body{font-family:'Segoe UI',system-ui,sans-serif;background:#0a0a12;color:#e0e0f0;min-height:100vh;padding:2rem}
  .wrap{max-width:1100px;margin:0 auto}
  h1{font-size:1.5rem;font-weight:700;margin-bottom:1.5rem;color:#a78bfa;display:flex;align-items:center;gap:.5rem}
  .card{background:#13131f;border:1px solid #1e1e30;border-radius:12px;padding:1.5rem;margin-bottom:1.5rem}
  .card h2{font-size:.95rem;font-weight:600;margin-bottom:1rem;color:#7c6fd0;text-transform:uppercase;letter-spacing:.03em}
  input,select{background:#0f0f1a;border:1px solid #2a2a40;border-radius:8px;padding:.6rem 1rem;color:#e0e0f0;font-size:.9rem;width:100%;margin-bottom:.75rem;font-family:inherit}
  input::placeholder{color:#555}
  .row{display:flex;gap:.75rem;flex-wrap:wrap}
  .row input,.row select{flex:1;min-width:150px}
  button{padding:.65rem 1.4rem;border:none;border-radius:8px;font-weight:600;cursor:pointer;font-size:.88rem;transition:all .2s;font-family:inherit}
  .btn-gen{background:#6c47ff;color:#fff}
  .btn-gen:hover{background:#5a3be0}
  .btn-rev{background:#dc2626;color:#fff}
  .btn-rst{background:#0891b2;color:#fff}
  .btn-rev:hover{background:#b91c1c}
  .btn-rst:hover{background:#0670a0}
  .keys-out{margin-top:1rem;background:#0a0a12;border-radius:8px;padding:1rem;font-family:'Consolas',monospace;font-size:.92rem;color:#4ade80;min-height:2rem;word-break:break-all;line-height:1.7}

  .stats-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:.85rem;margin-bottom:1.5rem}
  .stat{background:#13131f;border:1px solid #1e1e30;border-radius:12px;padding:1rem 1.1rem}
  .stat-num{font-family:'Consolas',monospace;font-weight:700;font-size:1.7rem;color:#fff}
  .stat-label{font-size:.72rem;color:#666;margin-top:.25rem;text-transform:uppercase;letter-spacing:.03em}
  .stat.accent .stat-num{color:#a78bfa}
  .stat.go .stat-num{color:#4ade80}
  .stat.warn .stat-num{color:#fb923c}
  .stat.stop .stat-num{color:#f87171}

  .toolbar{display:flex;gap:.75rem;flex-wrap:wrap;margin-bottom:1rem;align-items:center}
  .toolbar input{flex:2;min-width:200px;margin-bottom:0}
  .toolbar select{flex:1;min-width:140px;margin-bottom:0}
  .toolbar button{white-space:nowrap}

  table{width:100%;border-collapse:collapse;font-size:.81rem}
  th{text-align:left;padding:.55rem .75rem;color:#666;border-bottom:1px solid #1e1e30;font-weight:500;white-space:nowrap;position:sticky;top:0;background:#13131f}
  td{padding:.55rem .75rem;border-bottom:1px solid #13131f;vertical-align:middle}
  tr:hover td{background:#0f0f18}
  .badge{display:inline-block;padding:.2rem .6rem;border-radius:20px;font-size:.72rem;font-weight:600}
  .badge.active{background:#0d2d0d;color:#4ade80;border:1px solid #166534}
  .badge.revoked{background:#2d0d0d;color:#f87171;border:1px solid #7f1d1d}
  .badge.banned{background:#2d1a0d;color:#fb923c;border:1px solid #92400e}
  .badge.locked{background:#0d1a2d;color:#60a5fa;border:1px solid #1e40af}
  .keycell{display:flex;align-items:center;gap:.4rem;font-family:'Consolas',monospace;color:#a78bfa}
  .copy-btn{background:none;border:1px solid #2a2a40;border-radius:5px;color:#666;padding:.15rem .4rem;font-size:.7rem;cursor:pointer}
  .copy-btn:hover{color:#a78bfa;border-color:#7c6fd0}
  .dim{color:#666;font-size:.75rem}
  .faint{color:#444}
  .stale{color:#fb923c}
  .mono-small{font-family:'Consolas',monospace;font-size:.73rem;color:#666}
  .msg{padding:.75rem 1rem;border-radius:8px;margin-top:.75rem;font-size:.85rem}
  .msg.ok{background:#0d2d0d;color:#4ade80;border:1px solid #166534}
  .msg.err{background:#2d0d0d;color:#f87171;border:1px solid #7f1d1d}
  .empty{color:#666;text-align:center;padding:2rem}
</style>
</head>
<body>
<div class="wrap">
<h1>⚡ Yupoo Downloader — License Manager</h1>

<div class="stats-row" id="statsRow"></div>

<div class="card">
  <h2>Generate License Keys</h2>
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
  <h2>Revoke / Reset Key</h2>
  <div class="row">
    <input id="actionKey" placeholder="AXAY-XXXX-XXXX-XXXX"/>
    <button class="btn-rev" onclick="revokeKey()">Revoke</button>
    <button class="btn-rst" onclick="resetKey()">Reset Hardware</button>
  </div>
  <div id="actionMsg"></div>
</div>

<div class="card">
  <h2>All Licenses</h2>
  <div class="toolbar">
    <input id="searchBox" placeholder="Search by key, buyer, or email..." oninput="renderTable()"/>
    <select id="statusFilter" onchange="renderTable()">
      <option value="">All statuses</option>
      <option value="active">Active</option>
      <option value="revoked">Revoked</option>
      <option value="banned">Banned</option>
    </select>
    <button class="btn-gen" onclick="loadLicenses()">🔄 Refresh</button>
  </div>
  <div style="overflow-x:auto">
  <table id="licenseTable">
    <thead><tr>
      <th>Key</th><th>Status</th><th>Buyer</th><th>Hardware</th><th>Activated</th><th>Last Seen</th><th>Uses</th><th>Created</th><th>Notes</th>
    </tr></thead>
    <tbody id="licenseBody"><tr><td colspan="9" class="empty">Click Refresh to load</td></tr></tbody>
  </table>
  </div>
</div>
</div>

<script>
const PWD = prompt("Enter admin password:") || "";
let allLicenses = [];

async function api(path, method="GET", body=null) {
  const res = await fetch(path, {
    method,
    headers: {"Content-Type":"application/json","X-Admin-Password": PWD},
    body: body ? JSON.stringify(body) : null
  });
  return res.json();
}

function timeAgo(ts) {
  if (!ts) return null;
  const then = new Date(ts.replace(' ', 'T') + 'Z');
  const mins = Math.floor((Date.now() - then.getTime()) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return `${Math.floor(days / 30)}mo ago`;
}

function daysSince(ts) {
  if (!ts) return Infinity;
  const then = new Date(ts.replace(' ', 'T') + 'Z');
  return (Date.now() - then.getTime()) / 86400000;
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

function copyKey(key) {
  navigator.clipboard.writeText(key).catch(()=>{});
}

function renderStats(data) {
  const total = data.length;
  const active = data.filter(r => r.status === 'active').length;
  const revoked = data.filter(r => r.status === 'revoked' || r.status === 'banned').length;
  const locked = data.filter(r => r.hardware_id).length;
  const neverActivated = total - locked;
  document.getElementById("statsRow").innerHTML = `
    <div class="stat"><div class="stat-num">${total}</div><div class="stat-label">Total Keys</div></div>
    <div class="stat go"><div class="stat-num">${active}</div><div class="stat-label">Active</div></div>
    <div class="stat accent"><div class="stat-num">${locked}</div><div class="stat-label">Activated</div></div>
    <div class="stat warn"><div class="stat-num">${neverActivated}</div><div class="stat-label">Never Used</div></div>
    <div class="stat stop"><div class="stat-num">${revoked}</div><div class="stat-label">Revoked/Banned</div></div>
  `;
}

async function loadLicenses() {
  const data = await api("/admin/list");
  if (!Array.isArray(data)) return;
  allLicenses = data;
  renderStats(data);
  renderTable();
}

function renderTable() {
  const q = (document.getElementById("searchBox").value || "").trim().toLowerCase();
  const statusFilter = document.getElementById("statusFilter").value;
  let data = allLicenses;
  if (statusFilter) data = data.filter(r => r.status === statusFilter);
  if (q) data = data.filter(r =>
    r.key.toLowerCase().includes(q) ||
    (r.buyer_name || '').toLowerCase().includes(q) ||
    (r.buyer_email || '').toLowerCase().includes(q)
  );

  const tbody = document.getElementById("licenseBody");
  if (data.length === 0) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty">${allLicenses.length === 0 ? 'No licenses yet' : 'No matches'}</td></tr>`;
    return;
  }
  tbody.innerHTML = data.map(r => {
    const lastSeenAgo = timeAgo(r.last_seen_at);
    const stale = r.hardware_id && daysSince(r.last_seen_at) > 30;
    return `
    <tr>
      <td><div class="keycell">${r.key}<button class="copy-btn" onclick="copyKey('${r.key}')" title="Copy key">copy</button></div></td>
      <td><span class="badge ${r.status}">${r.status}</span>${r.hardware_id ? ' <span class="badge locked">locked</span>' : ''}</td>
      <td>${r.buyer_name || '<span class="faint">-</span>'}<br/><span class="dim">${r.buyer_email || ''}</span></td>
      <td class="mono-small">${r.hardware_id ? r.hardware_id.substring(0,16)+'...' : '<span class="faint">Not activated</span>'}</td>
      <td class="dim">${r.activated_at ? timeAgo(r.activated_at) : '-'}</td>
      <td class="${stale?'stale':'dim'}">${lastSeenAgo || '<span class="faint">never</span>'}</td>
      <td class="mono-small">${r.verify_count || 0}</td>
      <td class="dim">${timeAgo(r.created_at)}</td>
      <td class="dim">${r.notes || '-'}</td>
    </tr>
  `;
  }).join('');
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
