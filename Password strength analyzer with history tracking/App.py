"""
Password Strength Analyzer & History Tracker
=============================================
Uses zxcvbn for realistic entropy scoring (not simple Shannon entropy).
zxcvbn models real-world attack patterns: dictionary attacks, keyboard walks,
date patterns, repeats, and sequences — giving a score 0-4 where:
  0-1 = trivially crackable  |  2 = weak  |  3 = good  |  4 = strong

bcrypt handles hashing with built-in salt — safe for history comparison.
"""

from flask import Flask, request, jsonify
import sqlite3, bcrypt, zxcvbn as zx, os, json

app = Flask(__name__)
DB = "passwords.db"

# ── DB SETUP ─────────────────────────────────────────────────────────────────
def init_db():
    with sqlite3.connect(DB) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL,
            hash    TEXT NOT NULL,
            ts      DATETIME DEFAULT CURRENT_TIMESTAMP
        )""")
init_db()

# ── HELPERS ───────────────────────────────────────────────────────────────────
def check_reuse(user_id: str, password: str) -> bool:
    with sqlite3.connect(DB) as c:
        rows = c.execute("SELECT hash FROM history WHERE user_id=?", (user_id,)).fetchall()
    pw = password.encode()
    return any(bcrypt.checkpw(pw, r[0].encode()) for r in rows)

def save_hash(user_id: str, password: str):
    h = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    with sqlite3.connect(DB) as c:
        c.execute("INSERT INTO history(user_id,hash) VALUES(?,?)", (user_id, h))

def history_count(user_id: str) -> int:
    with sqlite3.connect(DB) as c:
        return c.execute("SELECT COUNT(*) FROM history WHERE user_id=?", (user_id,)).fetchone()[0]

# ── API ───────────────────────────────────────────────────────────────────────
@app.route("/analyze", methods=["POST"])
def analyze():
    data     = request.get_json(force=True)
    password = data.get("password", "")
    user_id  = data.get("user_id", "user_01")

    if not password:
        return jsonify({"error": "Empty password"}), 400

    # 1 — Reuse check
    if check_reuse(user_id, password):
        return jsonify({
            "reused": True,
            "alert":  "SECURITY ALERT: Password reuse detected from history.",
            "score":  -1
        })

    # 2 — Strength analysis
    r     = zx.zxcvbn(password)
    score = r["score"]
    saved = False

    # 3 — Save if strong enough
    if score >= 3:
        save_hash(user_id, password)
        saved = True

    crack_display = r["crack_times_display"]["offline_slow_hashing_1e4_per_second"]
    feedback = r.get("feedback", {})

    return jsonify({
        "reused":      False,
        "score":       score,
        "crack_time":  crack_display,
        "warning":     feedback.get("warning", ""),
        "suggestions": feedback.get("suggestions", []),
        "length":      len(password),
        "guesses_log10": round(r.get("guesses_log10", 0), 2),
        "saved":       saved,
        "history_count": history_count(user_id)
    })

@app.route("/history/<user_id>", methods=["DELETE"])
def clear_history(user_id):
    with sqlite3.connect(DB) as c:
        c.execute("DELETE FROM history WHERE user_id=?", (user_id,))
    return jsonify({"cleared": True})

# ── SERVE FRONTEND ────────────────────────────────────────────────────────────
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CipherGuard · Password Analyzer</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;600;700&family=Inter:wght@300;400;600&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#080c14;--surface:#0d1220;--surface2:#111827;
  --border:#1e2d45;--border2:#243352;
  --cyan:#00e5ff;--cyan-dim:#00b8cc;--cyan-glow:rgba(0,229,255,.18);
  --green:#00ff88;--green-dim:#00cc6a;
  --amber:#ffb300;--red:#ff3b5c;--red-dim:#cc2244;
  --text:#c8d8f0;--text-dim:#6b7fa3;--text-bright:#eaf2ff;
  --mono:'JetBrains Mono',monospace;--sans:'Inter',sans-serif;
}
html{scroll-behavior:smooth}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;overflow-x:hidden}

/* GRID NOISE OVERLAY */
body::before{content:'';position:fixed;inset:0;
  background-image:repeating-linear-gradient(0deg,transparent,transparent 39px,rgba(0,229,255,.025) 40px),
                   repeating-linear-gradient(90deg,transparent,transparent 39px,rgba(0,229,255,.025) 40px);
  pointer-events:none;z-index:0}

/* HEADER */
header{position:relative;z-index:10;border-bottom:1px solid var(--border);
  background:linear-gradient(180deg,rgba(0,229,255,.04) 0%,transparent 100%);
  padding:18px 32px;display:flex;align-items:center;gap:16px}
.logo-icon{width:36px;height:36px;border:2px solid var(--cyan);border-radius:8px;
  display:flex;align-items:center;justify-content:center;
  box-shadow:0 0 16px var(--cyan-glow),inset 0 0 8px var(--cyan-glow)}
.logo-icon svg{width:18px;height:18px;stroke:var(--cyan);fill:none;stroke-width:2}
.logo-text{font-family:var(--mono);font-size:18px;font-weight:700;color:var(--text-bright);letter-spacing:.06em}
.logo-text span{color:var(--cyan)}
.header-right{margin-left:auto;display:flex;gap:24px;align-items:center}
.status-pill{font-family:var(--mono);font-size:11px;padding:4px 12px;border-radius:20px;
  border:1px solid var(--green);color:var(--green);background:rgba(0,255,136,.06);letter-spacing:.08em}
.status-pill::before{content:'● ';animation:blink 2s infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
.user-badge{font-family:var(--mono);font-size:11px;color:var(--text-dim);letter-spacing:.05em}

/* MAIN LAYOUT */
main{position:relative;z-index:5;max-width:1100px;margin:0 auto;padding:40px 24px 80px}

/* SECTION HEADER */
.sec-label{font-family:var(--mono);font-size:10px;letter-spacing:.15em;color:var(--cyan-dim);
  text-transform:uppercase;margin-bottom:12px;display:flex;align-items:center;gap:8px}
.sec-label::before{content:'';display:inline-block;width:24px;height:1px;background:var(--cyan-dim)}

/* INPUT CARD */
.input-card{background:var(--surface);border:1px solid var(--border2);border-radius:16px;
  padding:32px;margin-bottom:24px;
  box-shadow:0 0 40px rgba(0,229,255,.05),0 8px 32px rgba(0,0,0,.4)}
.input-card h1{font-family:var(--mono);font-size:22px;font-weight:700;color:var(--text-bright);
  margin-bottom:6px;letter-spacing:-.01em}
.input-card h1 span{color:var(--cyan)}
.subtitle{font-size:13px;color:var(--text-dim);margin-bottom:28px;line-height:1.5}

.pw-wrap{position:relative;margin-bottom:20px}
.pw-input{width:100%;background:rgba(0,229,255,.03);border:1px solid var(--border2);
  border-radius:10px;padding:16px 52px 16px 18px;
  font-family:var(--mono);font-size:16px;color:var(--text-bright);
  outline:none;letter-spacing:.1em;transition:border-color .2s,box-shadow .2s;caret-color:var(--cyan)}
.pw-input:focus{border-color:var(--cyan-dim);
  box-shadow:0 0 0 3px var(--cyan-glow),0 0 20px var(--cyan-glow)}
.pw-input::placeholder{color:var(--text-dim);letter-spacing:.02em}
.eye-btn{position:absolute;right:14px;top:50%;transform:translateY(-50%);
  background:none;border:none;cursor:pointer;color:var(--text-dim);
  padding:4px;transition:color .2s}
.eye-btn:hover{color:var(--cyan)}
.eye-btn svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:1.8}

.row{display:flex;gap:12px;align-items:center}
.analyze-btn{background:linear-gradient(135deg,var(--cyan),var(--cyan-dim));
  border:none;border-radius:10px;padding:14px 32px;
  font-family:var(--mono);font-size:13px;font-weight:600;letter-spacing:.08em;
  color:#000;cursor:pointer;transition:all .2s;white-space:nowrap}
.analyze-btn:hover{box-shadow:0 0 24px rgba(0,229,255,.5);transform:translateY(-1px)}
.analyze-btn:active{transform:translateY(0)}
.clear-btn{background:transparent;border:1px solid var(--border2);border-radius:10px;
  padding:14px 20px;font-family:var(--mono);font-size:12px;color:var(--text-dim);
  cursor:pointer;transition:all .2s;letter-spacing:.06em}
.clear-btn:hover{border-color:var(--red);color:var(--red)}

/* STRENGTH BAR */
.bar-section{margin-top:22px}
.bar-meta{display:flex;justify-content:space-between;margin-bottom:8px;
  font-family:var(--mono);font-size:11px;color:var(--text-dim)}
.bar-track{height:6px;background:rgba(255,255,255,.06);border-radius:3px;overflow:hidden}
.bar-fill{height:100%;width:0%;border-radius:3px;
  transition:width .6s cubic-bezier(.23,1,.32,1),background .6s;
  background:var(--red)}
.bar-fill.s0{width:5%;background:var(--red);box-shadow:0 0 8px var(--red)}
.bar-fill.s1{width:28%;background:var(--red-dim)}
.bar-fill.s2{width:52%;background:var(--amber);box-shadow:0 0 8px var(--amber)}
.bar-fill.s3{width:76%;background:var(--cyan-dim);box-shadow:0 0 8px var(--cyan)}
.bar-fill.s4{width:100%;background:var(--green);box-shadow:0 0 12px var(--green)}

/* TWO-COL GRID */
.grid{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:24px}
@media(max-width:680px){.grid{grid-template-columns:1fr}}

/* PANELS */
.panel{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:24px;
  position:relative;overflow:hidden}
.panel::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;
  background:linear-gradient(90deg,transparent,var(--cyan-dim),transparent)}

/* SCORE DISPLAY */
.score-big{display:flex;align-items:center;gap:20px;margin-bottom:20px}
.score-ring{width:76px;height:76px;border-radius:50%;border:3px solid var(--border2);
  display:flex;align-items:center;justify-content:center;flex-shrink:0;
  font-family:var(--mono);font-size:28px;font-weight:700;color:var(--text-dim);
  transition:all .4s;position:relative}
.score-ring.active{border-color:var(--cyan);color:var(--cyan);
  box-shadow:0 0 0 6px var(--cyan-glow),0 0 24px var(--cyan-glow)}
.score-info{flex:1}
.score-label{font-family:var(--mono);font-size:18px;font-weight:700;color:var(--text-dim);
  transition:color .3s;margin-bottom:4px}
.crack-time{font-family:var(--mono);font-size:11px;color:var(--text-dim);letter-spacing:.04em}
.crack-time span{color:var(--text-bright)}

.stat-row{display:flex;justify-content:space-between;align-items:center;
  padding:8px 0;border-bottom:1px solid rgba(255,255,255,.04);
  font-family:var(--mono);font-size:12px}
.stat-row:last-child{border:none}
.stat-k{color:var(--text-dim)}
.stat-v{color:var(--text-bright);font-weight:600}

/* TERMINAL */
.terminal{background:#060a10;border:1px solid var(--border);border-radius:14px;
  padding:0;overflow:hidden;margin-bottom:24px}
.term-bar{background:var(--surface2);padding:10px 18px;display:flex;align-items:center;gap:8px;
  border-bottom:1px solid var(--border)}
.dot{width:10px;height:10px;border-radius:50%}
.dot-r{background:#ff5f57}.dot-y{background:#febc2e}.dot-g{background:#28c840}
.term-title{font-family:var(--mono);font-size:11px;color:var(--text-dim);margin-left:8px;letter-spacing:.06em}
.term-body{padding:20px 22px;font-family:var(--mono);font-size:12.5px;line-height:1.9;
  min-height:140px;max-height:280px;overflow-y:auto}
.term-body::-webkit-scrollbar{width:4px}
.term-body::-webkit-scrollbar-track{background:transparent}
.term-body::-webkit-scrollbar-thumb{background:var(--border2);border-radius:2px}
.t-prompt{color:var(--cyan);user-select:none}
.t-ok{color:var(--green)}
.t-warn{color:var(--amber)}
.t-err{color:var(--red)}
.t-dim{color:var(--text-dim)}
.t-val{color:var(--text-bright)}
.t-line{display:block;margin-bottom:2px}

/* ALERT BANNER */
.alert-banner{display:none;background:rgba(255,59,92,.1);border:1px solid var(--red);
  border-radius:10px;padding:14px 20px;font-family:var(--mono);font-size:12px;
  color:var(--red);letter-spacing:.04em;margin-bottom:20px}
.alert-banner.show{display:flex;align-items:center;gap:12px}
.alert-banner svg{flex-shrink:0;width:18px;height:18px;stroke:var(--red);fill:none;stroke-width:2}

/* SUGGESTIONS */
.suggestions{margin-top:12px}
.sug-item{display:flex;align-items:flex-start;gap:10px;
  padding:8px 12px;border-radius:7px;background:rgba(255,179,0,.05);
  border-left:2px solid var(--amber);margin-bottom:7px;
  font-family:var(--mono);font-size:11.5px;color:var(--text);line-height:1.5}
.sug-item::before{content:'▸';color:var(--amber);flex-shrink:0;margin-top:1px}

/* HISTORY BADGE */
.hist-pill{font-family:var(--mono);font-size:11px;padding:4px 10px;
  background:rgba(0,229,255,.06);border:1px solid var(--border);
  border-radius:20px;color:var(--text-dim);display:inline-block;margin-top:12px}
.hist-pill span{color:var(--cyan)}

/* SAVED TOAST */
.saved-badge{display:none;align-items:center;gap:6px;font-family:var(--mono);
  font-size:11px;color:var(--green);margin-top:8px}
.saved-badge.show{display:flex}
.saved-badge svg{width:14px;height:14px;stroke:var(--green);fill:none;stroke-width:2.5}

/* LOADING */
.analyze-btn.loading{opacity:.7;pointer-events:none}
.spinner{display:inline-block;width:14px;height:14px;border:2px solid rgba(0,0,0,.3);
  border-top-color:#000;border-radius:50%;animation:spin .6s linear infinite;margin-right:6px}
@keyframes spin{to{transform:rotate(360deg)}}

/* SCORE COLORS */
.c-idle{color:var(--text-dim)!important}
.c-red{color:var(--red)!important;border-color:var(--red)!important;box-shadow:0 0 0 6px rgba(255,59,92,.12),0 0 24px rgba(255,59,92,.15)!important}
.c-amber{color:var(--amber)!important;border-color:var(--amber)!important;box-shadow:0 0 0 6px rgba(255,179,0,.12)!important}
.c-cyan{color:var(--cyan)!important;border-color:var(--cyan)!important;box-shadow:0 0 0 6px var(--cyan-glow),0 0 24px var(--cyan-glow)!important}
.c-green{color:var(--green)!important;border-color:var(--green)!important;box-shadow:0 0 0 6px rgba(0,255,136,.12),0 0 28px rgba(0,255,136,.2)!important}
</style>
</head>
<body>
<header>
  <div class="logo-icon">
    <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
  </div>
  <div class="logo-text">Cipher<span>Guard</span></div>
  <div class="header-right">
    <div class="status-pill">SYSTEM ONLINE</div>
    <div class="user-badge">USER_ID: user_01</div>
  </div>
</header>

<main>
  <!-- INPUT CARD -->
  <div class="input-card">
    <div class="sec-label">Password Analysis Engine</div>
    <h1>Security <span>Audit</span> Terminal</h1>
    <p class="subtitle">Real-time cryptographic strength analysis using zxcvbn pattern modeling. Passwords scoring ≥ 3 are committed to encrypted history.</p>

    <div class="alert-banner" id="alertBanner">
      <svg viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
      <span id="alertText"></span>
    </div>

    <div class="pw-wrap">
      <input class="pw-input" type="password" id="pwInput" placeholder="Enter password to analyze..." autocomplete="off" spellcheck="false">
      <button class="eye-btn" id="eyeBtn" onclick="toggleEye()" title="Toggle visibility">
        <svg id="eyeIcon" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
      </button>
    </div>

    <div class="row">
      <button class="analyze-btn" id="analyzeBtn" onclick="analyze()">▶ ANALYZE</button>
      <button class="clear-btn" onclick="clearHistory()">✕ CLEAR HISTORY</button>
    </div>

    <div class="bar-section">
      <div class="bar-meta">
        <span id="barLabel" style="font-family:var(--mono);font-size:11px;color:var(--text-dim)">STRENGTH INDEX</span>
        <span id="barScore" style="color:var(--text-dim)">—</span>
      </div>
      <div class="bar-track"><div class="bar-fill" id="barFill"></div></div>
    </div>
  </div>

  <!-- METRICS GRID -->
  <div class="grid">
    <div class="panel">
      <div class="sec-label">Threat Assessment</div>
      <div class="score-big">
        <div class="score-ring c-idle" id="scoreRing">—</div>
        <div class="score-info">
          <div class="score-label" id="scoreLabel">AWAITING INPUT</div>
          <div class="crack-time">Crack estimate: <span id="crackTime">—</span></div>
        </div>
      </div>
      <div class="stat-row"><span class="stat-k">Length</span><span class="stat-v" id="statLen">—</span></div>
      <div class="stat-row"><span class="stat-k">Entropy (log₁₀ guesses)</span><span class="stat-v" id="statEnt">—</span></div>
      <div class="stat-row"><span class="stat-k">History entries</span><span class="stat-v" id="statHist">—</span></div>
      <div class="saved-badge" id="savedBadge">
        <svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg> Committed to encrypted history
      </div>
    </div>

    <div class="panel">
      <div class="sec-label">Hardening Directives</div>
      <div id="suggestions"><p style="font-family:var(--mono);font-size:12px;color:var(--text-dim)">Run analysis to receive directives...</p></div>
    </div>
  </div>

  <!-- TERMINAL -->
  <div class="terminal">
    <div class="term-bar">
      <div class="dot dot-r"></div><div class="dot dot-y"></div><div class="dot dot-g"></div>
      <div class="term-title">cipherguard@ops:~$ — ANALYSIS LOG</div>
    </div>
    <div class="term-body" id="termBody">
      <span class="t-line"><span class="t-prompt">$ </span><span class="t-dim">CipherGuard v2.0 initialized</span></span>
      <span class="t-line"><span class="t-prompt">$ </span><span class="t-dim">zxcvbn engine loaded · bcrypt · sqlite3</span></span>
      <span class="t-line"><span class="t-prompt">$ </span><span class="t-ok">System ready. Awaiting password submission...</span></span>
    </div>
  </div>
</main>

<script>
const LABELS = ['CRITICAL','VULNERABLE','WEAK','SECURE','HARDENED'];
const COLORS  = ['c-red','c-red','c-amber','c-cyan','c-green'];
const BAR_CLS = ['s0','s1','s2','s3','s4'];

const $ = id => document.getElementById(id);

function toggleEye(){
  const i = $('pwInput'), showing = i.type === 'text';
  i.type = showing ? 'password' : 'text';
  $('eyeIcon').innerHTML = showing
    ? '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>'
    : '<path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/>';
}

function log(cls, text){
  const t = $('termBody');
  t.innerHTML += `<span class="t-line"><span class="t-prompt">$ </span><span class="${cls}">${text}</span></span>`;
  t.scrollTop = t.scrollHeight;
}

function setAlert(msg){
  const b = $('alertBanner');
  if(msg){ $('alertText').textContent = msg; b.classList.add('show'); }
  else { b.classList.remove('show'); }
}

async function analyze(){
  const pw = $('pwInput').value;
  if(!pw){ log('t-warn','ERROR: Empty string submitted'); return; }

  const btn = $('analyzeBtn');
  btn.classList.add('loading');
  btn.innerHTML = '<span class="spinner"></span> SCANNING...';
  setAlert('');
  $('savedBadge').classList.remove('show');
  log('t-dim', `Initiating scan on ${pw.length}-char input...`);

  try{
    const res  = await fetch('/analyze',{method:'POST',headers:{'Content-Type':'application/json'},
                   body:JSON.stringify({password:pw,user_id:'user_01'})});
    const data = await res.json();

    if(data.reused){
      setAlert(data.alert);
      log('t-err', data.alert);
      $('barFill').className = 'bar-fill s0';
      $('barScore').textContent = 'BLOCKED';
      $('scoreRing').className = 'score-ring c-red';
      $('scoreRing').textContent = '✕';
      $('scoreLabel').textContent = 'REUSE DETECTED';
      return;
    }

    const s = data.score;
    const cc = COLORS[s], lbl = LABELS[s];

    // Bar
    $('barFill').className = `bar-fill ${BAR_CLS[s]}`;
    $('barScore').textContent = `${s}/4 · ${lbl}`;
    $('barScore').style.color = `var(--${cc.replace('c-','')})`;

    // Ring
    $('scoreRing').className = `score-ring ${cc}`;
    $('scoreRing').textContent = s;
    $('scoreLabel').textContent = lbl;
    $('crackTime').textContent = data.crack_time;

    // Stats
    $('statLen').textContent = `${data.length} chars`;
    $('statEnt').textContent = data.guesses_log10;
    $('statHist').textContent = data.history_count;

    // Suggestions
    const sugBox = $('suggestions');
    let html = '';
    if(data.warning) html += `<div class="sug-item" style="border-left-color:var(--red);background:rgba(255,59,92,.05)">${data.warning}</div>`;
    if(data.suggestions.length){
      data.suggestions.forEach(s => html += `<div class="sug-item">${s}</div>`);
    } else {
      html = '<p style="font-family:var(--mono);font-size:12px;color:var(--green)">▸ No critical weaknesses detected.</p>';
    }
    sugBox.innerHTML = html;

    // Saved badge
    if(data.saved){ $('savedBadge').classList.add('show'); }

    // Log
    const tclass = s >= 3 ? 't-ok' : s === 2 ? 't-warn' : 't-err';
    log(tclass, `SCORE: ${s}/4  LABEL: ${lbl}  CRACK: ${data.crack_time}`);
    log('t-dim', `LENGTH: ${data.length}  LOG10_GUESSES: ${data.guesses_log10}  SAVED: ${data.saved}`);
    if(data.warning) log('t-warn', `WARN: ${data.warning}`);

  } catch(e){
    log('t-err','Network error — backend unreachable');
  } finally{
    btn.classList.remove('loading');
    btn.innerHTML = '▶ ANALYZE';
  }
}

async function clearHistory(){
  if(!confirm('Clear all stored password hashes for user_01?')) return;
  await fetch('/history/user_01',{method:'DELETE'});
  $('statHist').textContent = '0';
  log('t-warn','History cleared — all stored hashes purged');
  $('savedBadge').classList.remove('show');
}

$('pwInput').addEventListener('keydown', e => { if(e.key==='Enter') analyze(); });
</script>
</body>
</html>"""

@app.route("/")
def index():
    return HTML

if __name__ == "__main__":
    app.run(debug=True, port=5000)