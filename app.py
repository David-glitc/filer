#!/usr/bin/env python3
"""FILER — home directory file manager. Stdlib only.

- Full read/write navigation over FM_ROOT (default /home/david).
- Password-protected (FM_PASSWORD env), stateless HMAC session cookie.
- Upload to any folder, download, delete, rename, create folders.
- Per-request upload cap of 1 GB; live disk stats.
"""

import hmac
import hashlib
import json
import mimetypes
import os
import re
import shutil
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.realpath(os.environ.get("FM_STORAGE", "/home/david"))
PORT = int(os.environ.get("FM_PORT", "9090"))
PASSWORD = os.environ.get("FM_PASSWORD", "")
MAX_UPLOAD = 1 * 1024 * 1024 * 1024  # 1 GB per upload request

SESSION_TOKEN = hmac.new(PASSWORD.encode() or b"-", b"filer-session-v1",
                         hashlib.sha256).hexdigest()

# --- brute-force protection ------------------------------------------------
# Persisted so blocks survive restarts and can be managed from the host
# terminal (same file path inside and outside the container).
SECURITY_FILE = os.environ.get(
    "FM_SECURITY_FILE", "/home/david/filemanager/security.json")
MAX_ATTEMPTS = 3
_sec_lock = threading.Lock()


def _load_security() -> dict:
    try:
        with open(SECURITY_FILE) as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    data.setdefault("attempts", {})
    data.setdefault("blocked", [])
    return data


def _save_security(data: dict):
    tmp = SECURITY_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, SECURITY_FILE)


def is_blocked(ip: str) -> bool:
    with _sec_lock:
        return ip in _load_security()["blocked"]


def record_login(ip: str, success: bool) -> bool:
    """Track a login attempt. Returns True if the IP is (now) blocked."""
    with _sec_lock:
        data = _load_security()
        if ip in data["blocked"]:
            return True
        if success:
            if data["attempts"].pop(ip, None) is not None:
                _save_security(data)
            return False
        count = data["attempts"].get(ip, 0) + 1
        data["attempts"][ip] = count
        if count >= MAX_ATTEMPTS:
            data["blocked"].append(ip)
        _save_security(data)
        return count >= MAX_ATTEMPTS


def safe_path(rel_path: str) -> str:
    rel_path = rel_path.strip().lstrip("/")
    full = os.path.realpath(os.path.join(ROOT, rel_path))
    if full != ROOT and not full.startswith(ROOT + os.sep):
        raise PermissionError("path escapes root")
    return full


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FILER // dashboard</title>
<meta name="description" content="FILER — self-hosted single-file VPS file manager. Browse, view, upload and manage files from a sharp black terminal-style dashboard.">
<meta name="theme-color" content="#000000">
<meta name="robots" content="noindex">
<meta property="og:title" content="FILER // dashboard">
<meta property="og:description" content="Self-hosted single-file VPS file manager with a terminal-style dashboard.">
<meta property="og:type" content="website">
<meta property="og:image" content="/logo.svg">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
  :root {
    --bg: #000; --panel: #0a0a0a; --panel2: #111; --hover: #161616;
    --border: #1e1e1e; --border2: #2c2c2c;
    --text: #e8e8e8; --muted: #6f6f6f; --dim: #444;
    --accent: #00e5a0; --accent-dim: rgba(0,229,160,.12);
    --danger: #ff5d5d; --warn: #ffb454;
    --mono: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body { background: var(--bg); color: var(--text); font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; overflow: hidden; }
  ::selection { background: var(--accent-dim); }
  ::-webkit-scrollbar { width: 10px; height: 10px; }
  ::-webkit-scrollbar-thumb { background: #222; border: 2px solid #000; border-radius: 6px; }
  ::-webkit-scrollbar-track { background: transparent; }

  .app { display: grid; grid-template-columns: 240px 1fr; height: 100vh; }

  /* ---------- sidebar ---------- */
  aside { background: var(--panel); border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0; }
  .brand { padding: 18px 18px 14px; border-bottom: 1px solid var(--border); }
  .brand h1 { font: 700 17px/1 var(--mono); letter-spacing: .14em; }
  .brand h1 b { color: var(--accent); }
  .brand .sub { font: 11px var(--mono); color: var(--muted); margin-top: 6px; }
  .side-section { padding: 14px 10px 6px; font: 600 10px var(--mono); color: var(--dim); letter-spacing: .18em; text-transform: uppercase; }
  nav { flex: 1; overflow-y: auto; padding-bottom: 10px; }
  .nav-item { display: flex; align-items: center; gap: 9px; padding: 7px 14px; cursor: pointer; color: #bdbdbd; font-size: 13px; border-left: 2px solid transparent; user-select: none; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .nav-item:hover { background: var(--hover); color: var(--text); }
  .nav-item.active { background: var(--accent-dim); color: var(--accent); border-left-color: var(--accent); }
  .nav-item .ico { width: 16px; text-align: center; flex: none; }
  .disk { border-top: 1px solid var(--border); padding: 14px 16px; }
  .disk .row1 { display: flex; justify-content: space-between; font: 11px var(--mono); color: var(--muted); margin-bottom: 7px; }
  .disk .row1 b { color: var(--text); }
  .meter { height: 6px; background: #161616; border: 1px solid var(--border); }
  .meter i { display: block; height: 100%; background: var(--accent); transition: width .5s; }
  .meter.hot i { background: var(--warn); }
  .disk .free { font: 10px var(--mono); color: var(--dim); margin-top: 6px; }
  .logout { padding: 10px 16px; border-top: 1px solid var(--border); font: 11px var(--mono); color: var(--muted); cursor: pointer; letter-spacing: .1em; }
  .logout:hover { color: var(--danger); }

  /* ---------- main ---------- */
  main { display: flex; flex-direction: column; min-width: 0; min-height: 0; }
  .topbar { display: flex; align-items: center; gap: 12px; padding: 12px 18px; border-bottom: 1px solid var(--border); background: var(--panel); }
  .crumbs { flex: 1; display: flex; align-items: center; gap: 2px; font: 13px var(--mono); overflow-x: auto; white-space: nowrap; scrollbar-width: none; }
  .crumbs::-webkit-scrollbar { display: none; }
  .crumbs a { color: var(--muted); cursor: pointer; padding: 3px 5px; text-decoration: none; }
  .crumbs a:hover { color: var(--accent); background: var(--hover); }
  .crumbs a:last-child { color: var(--text); }
  .crumbs .sep { color: var(--dim); }
  .search { background: var(--panel2); border: 1px solid var(--border); color: var(--text); font: 13px var(--mono); padding: 7px 11px; width: 220px; outline: none; }
  .search:focus { border-color: var(--accent); }
  .search::placeholder { color: var(--dim); }

  .toolbar { display: flex; align-items: center; gap: 8px; padding: 10px 18px; border-bottom: 1px solid var(--border); }
  button { font: 600 12px var(--mono); letter-spacing: .05em; background: var(--panel2); color: var(--text); border: 1px solid var(--border2); padding: 7px 14px; cursor: pointer; transition: .12s; }
  button:hover { border-color: var(--accent); color: var(--accent); }
  button.primary { background: var(--accent); border-color: var(--accent); color: #000; }
  button.primary:hover { filter: brightness(1.15); color: #000; }
  button.danger-btn { color: var(--danger); border-color: var(--border2); }
  button.danger-btn:hover { border-color: var(--danger); }
  .toolbar .spacer { flex: 1; }
  .toolbar .stat { font: 11px var(--mono); color: var(--muted); }
  .toggle { display: flex; align-items: center; gap: 6px; font: 11px var(--mono); color: var(--muted); cursor: pointer; user-select: none; }
  .toggle input { accent-color: var(--accent); }

  .dropzone { margin: 10px 18px 0; border: 1px dashed var(--border2); padding: 10px 14px; font: 12px var(--mono); color: var(--muted); display: none; align-items: center; gap: 12px; }
  .dropzone.visible { display: flex; }
  .dropzone.over { border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }
  .dropzone input[type=text] { flex: 1; background: var(--panel2); border: 1px solid var(--border); color: var(--text); font: 12px var(--mono); padding: 6px 10px; outline: none; }
  .dropzone input[type=text]:focus { border-color: var(--accent); }
  .dz-files { color: var(--accent); }
  progress { width: 100%; height: 4px; appearance: none; display: none; margin: 8px 18px 0; width: calc(100% - 36px); accent-color: var(--accent); }

  .grid { flex: 1; overflow-y: auto; padding: 6px 0 30px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  thead th { position: sticky; top: 0; background: var(--bg); z-index: 1; text-align: left; font: 600 10px var(--mono); letter-spacing: .15em; text-transform: uppercase; color: var(--dim); padding: 9px 14px; border-bottom: 1px solid var(--border); cursor: pointer; user-select: none; }
  thead th:hover { color: var(--accent); }
  thead th .arrow { color: var(--accent); margin-left: 4px; }
  tbody td { padding: 8px 14px; border-bottom: 1px solid #0d0d0d; }
  tbody tr { cursor: default; }
  tbody tr:hover { background: var(--hover); }
  tbody tr:hover .acts { opacity: 1; }
  .name-cell { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .name-cell .ico { width: 18px; text-align: center; flex: none; }
  .name-cell a { color: var(--text); text-decoration: none; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .name-cell a.dir { color: var(--accent); font-weight: 600; cursor: pointer; }
  .name-cell a:hover { text-decoration: underline; }
  .hidden-f .name-cell a { color: var(--muted); }
  td.size, td.mtime { font: 12px var(--mono); color: var(--muted); white-space: nowrap; }
  .acts { opacity: 0; transition: .12s; display: flex; gap: 6px; justify-content: flex-end; }
  .acts button { padding: 3px 9px; font-size: 10px; }
  .empty { padding: 60px 0; text-align: center; color: var(--dim); font: 13px var(--mono); }

  .statusbar { border-top: 1px solid var(--border); background: var(--panel); padding: 7px 18px; display: flex; gap: 20px; font: 11px var(--mono); color: var(--muted); }
  .statusbar .ok { color: var(--accent); }

  /* ---------- login ---------- */
  #login { position: fixed; inset: 0; background: #000; z-index: 100; display: flex; align-items: center; justify-content: center; }
  #login.hidden { display: none; }
  .login-card { width: 340px; border: 1px solid var(--border2); background: var(--panel); padding: 34px 30px; }
  .login-card h2 { font: 700 18px var(--mono); letter-spacing: .14em; margin-bottom: 4px; }
  .login-card h2 b { color: var(--accent); }
  .login-card p { font: 11px var(--mono); color: var(--muted); margin-bottom: 22px; }
  .login-card input { width: 100%; background: var(--panel2); border: 1px solid var(--border2); color: var(--text); font: 14px var(--mono); padding: 10px 12px; outline: none; margin-bottom: 14px; }
  .login-card input:focus { border-color: var(--accent); }
  .login-card button { width: 100%; padding: 10px; }
  .login-err { color: var(--danger); font: 11px var(--mono); margin-top: 10px; min-height: 14px; }

  /* ---------- viewer ---------- */
  #viewer { position: fixed; inset: 0; background: rgba(0,0,0,.88); z-index: 90; display: none; flex-direction: column; }
  #viewer.open { display: flex; }
  .v-head { display: flex; align-items: center; gap: 14px; padding: 12px 18px; background: var(--panel); border-bottom: 1px solid var(--border2); }
  .v-head .v-title { flex: 1; font: 600 13px var(--mono); color: var(--accent); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .v-head .v-meta { font: 11px var(--mono); color: var(--muted); }
  .v-body { flex: 1; overflow: auto; display: flex; align-items: center; justify-content: center; padding: 18px; min-height: 0; }
  .v-body pre { align-self: stretch; flex: 1; background: var(--panel); border: 1px solid var(--border); padding: 16px 20px; font: 12.5px/1.6 var(--mono); color: #d4d4d4; white-space: pre-wrap; word-break: break-all; overflow: auto; }
  .v-body img { max-width: 100%; max-height: 100%; object-fit: contain; border: 1px solid var(--border2); }
  .v-body video { max-width: 100%; max-height: 100%; outline: none; }
  .v-body audio { width: 70%; }
  .v-body iframe { width: 100%; height: 100%; border: 1px solid var(--border2); background: #fff; }
  .v-body .nopreview { color: var(--muted); font: 13px var(--mono); text-align: center; }
  .v-trunc { padding: 6px 18px; font: 11px var(--mono); color: var(--warn); display: none; }

  #toast { position: fixed; bottom: 18px; right: 18px; background: var(--panel2); border: 1px solid var(--accent); border-left-width: 3px; padding: 10px 16px; font: 12px var(--mono); opacity: 0; transform: translateY(8px); transition: .25s; pointer-events: none; z-index: 200; max-width: 420px; }
  #toast.show { opacity: 1; transform: none; }
  #toast.err { border-color: var(--danger); }
</style>
</head>
<body>

<div id="login" class="hidden">
  <div class="login-card">
    <h2><b>&gt;_</b> FILER</h2>
    <p>authentication required // /home/david</p>
    <input type="password" id="pw" placeholder="password" autocomplete="current-password">
    <button class="primary" id="loginBtn">UNLOCK</button>
    <div class="login-err" id="loginErr"></div>
  </div>
</div>

<div class="app">
  <aside>
    <div class="brand">
      <h1><b>&gt;_</b> FILER</h1>
      <div class="sub" id="rootLabel">/home/david</div>
    </div>
    <nav>
      <div class="side-section">Quick access</div>
      <div class="nav-item" data-path=""><span class="ico">~</span><span>home</span></div>
      <div id="quickNav"></div>
    </nav>
    <div class="disk">
      <div class="row1"><span>DISK</span><b id="diskPct">--%</b></div>
      <div class="meter" id="diskMeter"><i id="diskBar" style="width:0%"></i></div>
      <div class="free" id="diskFree"></div>
    </div>
    <div class="logout" id="logoutBtn">[ logout ]</div>
  </aside>

  <main>
    <div class="topbar">
      <div class="crumbs" id="crumbs"></div>
      <input class="search" id="filter" placeholder="filter...">
    </div>
    <div class="toolbar">
      <button class="primary" id="uploadToggle">+ UPLOAD</button>
      <button id="mkdirBtn">NEW FOLDER</button>
      <button id="refreshBtn">REFRESH</button>
      <span class="spacer"></span>
      <label class="toggle"><input type="checkbox" id="showHidden"> dotfiles</label>
      <span class="stat" id="countStat"></span>
    </div>
    <div class="dropzone" id="dropzone">
      <span id="dzLabel">drop files / click to pick</span>
      <span class="dz-files" id="dzFiles"></span>
      <input type="text" id="destInput" placeholder="dest (blank = current dir)">
      <button class="primary" id="uploadBtn">SEND</button>
    </div>
    <progress id="prog" max="100" value="0"></progress>
    <input type="file" id="fileInput" multiple hidden>
    <div class="grid">
      <table>
        <thead><tr>
          <th data-k="name">NAME<span class="arrow" id="ar-name"></span></th>
          <th data-k="size" style="width:110px">SIZE<span class="arrow" id="ar-size"></span></th>
          <th data-k="mtime" style="width:170px">MODIFIED<span class="arrow" id="ar-mtime"></span></th>
          <th style="width:190px;cursor:default"></th>
        </tr></thead>
        <tbody id="list"></tbody>
      </table>
      <div class="empty" id="empty" style="display:none">[ empty directory ]</div>
    </div>
    <div class="statusbar">
      <span class="ok" id="connStat">● online</span>
      <span id="pathStat"></span>
      <span id="sumStat"></span>
    </div>
  </main>
</div>
<div id="viewer">
  <div class="v-head">
    <span class="v-title" id="vTitle"></span>
    <span class="v-meta" id="vMeta"></span>
    <button id="vDownload">DOWNLOAD</button>
    <button id="vClose">CLOSE [ESC]</button>
  </div>
  <div class="v-trunc" id="vTrunc">// preview truncated — download for full file</div>
  <div class="v-body" id="vBody"></div>
</div>
<div id="toast"></div>

<script>
let cwd = "";
let entries = [];
let pendingFiles = [];
let sortKey = "name", sortAsc = true;

const $ = id => document.getElementById(id);
const fmt = b => b == null ? "" : b < 1024 ? b + " B" : b < 1048576 ? (b/1024).toFixed(1) + " K" : b < 1073741824 ? (b/1048576).toFixed(1) + " M" : (b/1073741824).toFixed(2) + " G";
const fdate = t => { const d = new Date(t*1000); return d.toISOString().slice(0,10) + " " + d.toTimeString().slice(0,5); };

const ICONS = { dir:"📁", img:"🖼️", vid:"🎬", aud:"🎵", zip:"📦", code:"📜", key:"🔑", doc:"📄" };
const EXT = n => n.split(".").pop().toLowerCase();
const IMG_X = "png jpg jpeg gif webp svg ico bmp avif".split(" ");
const VID_X = "mp4 webm mov mkv".split(" ");
const AUD_X = "mp3 wav flac ogg m4a aac".split(" ");
const TXT_X = ("txt md log json yml yaml toml ini cfg conf env sh bash py js mjs cjs ts tsx jsx "
  + "html css scss sql go rs c cpp h hpp java rb php xml csv tsv gitignore dockerfile lock "
  + "service pem pub crt key example local mdc").split(" ");
const TEXT_PREVIEW_CAP = 2 * 1024 * 1024;

function viewKind(e) {
  if (e.is_dir) return null;
  const x = EXT(e.name);
  if (IMG_X.includes(x)) return "img";
  if (VID_X.includes(x)) return "vid";
  if (AUD_X.includes(x)) return "aud";
  if (x === "pdf") return "pdf";
  if (TXT_X.includes(x) || !e.name.includes(".") || e.name.startsWith(".")) return "txt";
  if (e.size < 256 * 1024) return "txt";
  return null;
}
function icon(e) {
  if (e.is_dir) return ICONS.dir;
  const x = e.name.split(".").pop().toLowerCase();
  if ("png jpg jpeg gif webp svg ico bmp".includes(x)) return ICONS.img;
  if ("mp4 mkv webm mov avi".includes(x)) return ICONS.vid;
  if ("mp3 wav flac ogg m4a".includes(x)) return ICONS.aud;
  if ("zip tar gz tgz bz2 xz 7z rar".includes(x)) return ICONS.zip;
  if ("js ts py sh mjs go rs c cpp h json yml yaml toml md sql html css".includes(x)) return ICONS.code;
  if ("pem key pub crt".includes(x)) return ICONS.key;
  return ICONS.doc;
}

function toast(msg, ok = true) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.toggle("err", !ok);
  t.classList.add("show");
  clearTimeout(t._tm);
  t._tm = setTimeout(() => t.classList.remove("show"), 2800);
}

async function api(url, opts) {
  const r = await fetch(url, opts);
  if (r.status === 401) { showLogin(); throw new Error("auth required"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

/* ---------- login ---------- */
function showLogin() { $("login").classList.remove("hidden"); $("pw").focus(); }
async function doLogin() {
  $("loginErr").textContent = "";
  try {
    const r = await fetch("/api/login", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ password: $("pw").value }) });
    if (!r.ok) { $("loginErr").textContent = "// access denied"; return; }
    $("login").classList.add("hidden");
    $("pw").value = "";
    boot();
  } catch { $("loginErr").textContent = "// network error"; }
}
$("loginBtn").onclick = doLogin;
$("pw").onkeydown = e => { if (e.key === "Enter") doLogin(); };
$("logoutBtn").onclick = async () => { await fetch("/api/logout", { method: "POST" }); location.reload(); };

/* ---------- data ---------- */
async function refresh() {
  const data = await api("/api/list?path=" + encodeURIComponent(cwd));
  entries = data.entries;
  $("rootLabel").textContent = data.root;
  renderCrumbs();
  renderList();
  renderDisk(data.disk);
  if (cwd === "") renderQuickNav();
  $("connStat").textContent = "● online";
}

function renderDisk(d) {
  const pct = d.used / d.total * 100;
  $("diskPct").textContent = pct.toFixed(0) + "%";
  $("diskBar").style.width = pct.toFixed(1) + "%";
  $("diskMeter").classList.toggle("hot", pct > 85);
  $("diskFree").textContent = fmt(d.free) + " free of " + fmt(d.total);
}

function renderQuickNav() {
  const q = $("quickNav");
  q.innerHTML = "";
  for (const e of entries.filter(e => e.is_dir && !e.name.startsWith(".")).slice(0, 14)) {
    const div = document.createElement("div");
    div.className = "nav-item";
    div.dataset.path = e.name;
    div.innerHTML = '<span class="ico">📁</span>';
    const s = document.createElement("span");
    s.textContent = e.name;
    div.appendChild(s);
    q.appendChild(div);
  }
  markActiveNav();
}
function markActiveNav() {
  document.querySelectorAll(".nav-item").forEach(n => {
    n.classList.toggle("active", n.dataset.path === cwd || (n.dataset.path !== "" && cwd.startsWith(n.dataset.path + "/")));
    if (n.dataset.path === "" ) n.classList.toggle("active", cwd === "");
  });
}
document.querySelector("nav").addEventListener("click", e => {
  const item = e.target.closest(".nav-item");
  if (item) nav(item.dataset.path);
});

function nav(path) { cwd = path; $("filter").value = ""; refresh().catch(e => toast(e.message, false)); }

function renderCrumbs() {
  const c = $("crumbs");
  c.innerHTML = "";
  const mk = (label, path) => {
    const a = document.createElement("a");
    a.textContent = label;
    a.onclick = () => nav(path);
    return a;
  };
  c.appendChild(mk("~", ""));
  let acc = "";
  for (const part of cwd.split("/").filter(Boolean)) {
    acc += (acc ? "/" : "") + part;
    const sep = document.createElement("span");
    sep.className = "sep"; sep.textContent = "/";
    c.appendChild(sep);
    c.appendChild(mk(part, acc));
  }
  $("pathStat").textContent = "~/" + cwd;
  markActiveNav();
}

function visibleEntries() {
  const f = $("filter").value.trim().toLowerCase();
  const showH = $("showHidden").checked;
  let list = entries.filter(e => (showH || !e.name.startsWith(".")) && (!f || e.name.toLowerCase().includes(f)));
  list.sort((a, b) => {
    if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
    let v = 0;
    if (sortKey === "name") v = a.name.toLowerCase() < b.name.toLowerCase() ? -1 : 1;
    else v = (a[sortKey] || 0) - (b[sortKey] || 0);
    return sortAsc ? v : -v;
  });
  return list;
}

function renderList() {
  const tbody = $("list");
  tbody.innerHTML = "";
  const list = visibleEntries();
  $("empty").style.display = list.length ? "none" : "block";
  ["name","size","mtime"].forEach(k => $("ar-" + k).textContent = k === sortKey ? (sortAsc ? "▲" : "▼") : "");
  let files = 0, dirs = 0, bytes = 0;
  for (const e of list) {
    e.is_dir ? dirs++ : (files++, bytes += e.size);
    const rel = (cwd ? cwd + "/" : "") + e.name;
    const tr = document.createElement("tr");
    if (e.name.startsWith(".")) tr.className = "hidden-f";

    const tdN = document.createElement("td");
    const nc = document.createElement("div");
    nc.className = "name-cell";
    const ic = document.createElement("span"); ic.className = "ico"; ic.textContent = icon(e);
    const a = document.createElement("a");
    a.textContent = e.name;
    if (e.is_dir) { a.className = "dir"; a.onclick = () => nav(rel); }
    else if (viewKind(e)) { a.href = "#"; a.onclick = ev => { ev.preventDefault(); openViewer(e, rel); }; }
    else { a.href = "/api/download?path=" + encodeURIComponent(rel); }
    nc.append(ic, a);
    tdN.appendChild(nc);

    const tdS = document.createElement("td");
    tdS.className = "size"; tdS.textContent = e.is_dir ? "—" : fmt(e.size);
    const tdM = document.createElement("td");
    tdM.className = "mtime"; tdM.textContent = fdate(e.mtime);

    const tdA = document.createElement("td");
    const acts = document.createElement("div"); acts.className = "acts";
    if (!e.is_dir) {
      if (viewKind(e)) {
        const vw = document.createElement("button"); vw.textContent = "VIEW";
        vw.onclick = () => openViewer(e, rel);
        acts.appendChild(vw);
      }
      const dl = document.createElement("button"); dl.textContent = "GET";
      dl.onclick = () => location.href = "/api/download?path=" + encodeURIComponent(rel);
      acts.appendChild(dl);
    }
    const rn = document.createElement("button"); rn.textContent = "REN";
    rn.onclick = async () => {
      const nn = prompt("rename to:", e.name);
      if (!nn || nn === e.name) return;
      try { await api("/api/rename", post({ path: rel, new_name: nn })); toast("renamed → " + nn); refresh(); }
      catch (err) { toast(err.message, false); }
    };
    const del = document.createElement("button"); del.textContent = "DEL"; del.className = "danger-btn";
    del.onclick = async () => {
      if (!confirm("delete " + e.name + (e.is_dir ? " (recursive)" : "") + " ?")) return;
      try { await api("/api/delete", post({ path: rel })); toast("deleted " + e.name); refresh(); }
      catch (err) { toast(err.message, false); }
    };
    acts.append(rn, del);
    tdA.appendChild(acts);

    tr.append(tdN, tdS, tdM, tdA);
    tbody.appendChild(tr);
  }
  $("countStat").textContent = dirs + " dirs / " + files + " files";
  $("sumStat").textContent = fmt(bytes) + " in view";
}

const post = body => ({ method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(body) });

document.querySelectorAll("thead th[data-k]").forEach(th => {
  th.onclick = () => {
    const k = th.dataset.k;
    if (sortKey === k) sortAsc = !sortAsc; else { sortKey = k; sortAsc = true; }
    renderList();
  };
});
$("filter").oninput = renderList;
$("showHidden").onchange = renderList;
$("refreshBtn").onclick = () => refresh().then(() => toast("refreshed")).catch(e => toast(e.message, false));

/* ---------- viewer ---------- */
const viewer = $("viewer");
let viewerRel = null;

async function openViewer(e, rel) {
  viewerRel = rel;
  $("vTitle").textContent = "~/" + rel;
  $("vMeta").textContent = fmt(e.size) + "  " + fdate(e.mtime);
  $("vTrunc").style.display = "none";
  const body = $("vBody");
  body.innerHTML = "";
  viewer.classList.add("open");
  const raw = "/api/raw?path=" + encodeURIComponent(rel);
  const kind = viewKind(e);

  if (kind === "img") {
    const img = document.createElement("img"); img.src = raw; body.appendChild(img);
  } else if (kind === "vid") {
    const v = document.createElement("video"); v.src = raw; v.controls = true; v.autoplay = true; body.appendChild(v);
  } else if (kind === "aud") {
    const a = document.createElement("audio"); a.src = raw; a.controls = true; a.autoplay = true; body.appendChild(a);
  } else if (kind === "pdf") {
    const f = document.createElement("iframe"); f.src = raw; body.appendChild(f);
  } else {
    const pre = document.createElement("pre");
    pre.textContent = "// loading...";
    body.appendChild(pre);
    try {
      const r = await fetch(raw, { headers: e.size > TEXT_PREVIEW_CAP ? { Range: "bytes=0-" + (TEXT_PREVIEW_CAP - 1) } : {} });
      if (r.status === 401) { showLogin(); closeViewer(); return; }
      if (!r.ok) throw new Error("load failed (" + r.status + ")");
      const text = await r.text();
      if (text.includes("\uFFFD")) {
        pre.textContent = "";
        const np = document.createElement("div");
        np.className = "nopreview";
        np.textContent = "[ binary file — no preview ]";
        body.innerHTML = ""; body.appendChild(np);
      } else {
        pre.textContent = text || "[ empty file ]";
        if (e.size > TEXT_PREVIEW_CAP) $("vTrunc").style.display = "block";
      }
    } catch (err) { pre.textContent = "// " + err.message; }
  }
}
function closeViewer() {
  viewer.classList.remove("open");
  $("vBody").innerHTML = "";
  viewerRel = null;
}
$("vClose").onclick = closeViewer;
$("vDownload").onclick = () => { if (viewerRel) location.href = "/api/download?path=" + encodeURIComponent(viewerRel); };
viewer.onclick = e => { if (e.target === viewer || e.target === $("vBody")) closeViewer(); };
document.addEventListener("keydown", e => { if (e.key === "Escape" && viewer.classList.contains("open")) closeViewer(); });

/* ---------- mkdir ---------- */
$("mkdirBtn").onclick = async () => {
  const name = prompt("new folder name (or nested path):");
  if (!name) return;
  try { await api("/api/mkdir", post({ path: (cwd ? cwd + "/" : "") + name })); toast("created " + name); refresh(); }
  catch (e) { toast(e.message, false); }
};

/* ---------- upload ---------- */
const dz = $("dropzone");
$("uploadToggle").onclick = () => dz.classList.toggle("visible");
$("dzLabel").onclick = () => $("fileInput").click();
$("fileInput").onchange = e => setPending([...e.target.files]);
function setPending(files) {
  pendingFiles = files;
  $("dzFiles").textContent = files.length ? files.length + " file(s): " + files.map(f => f.name).join(", ").slice(0, 90) : "";
  if (files.length) dz.classList.add("visible");
}
document.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("visible", "over"); });
document.addEventListener("dragleave", e => { if (!e.relatedTarget) dz.classList.remove("over"); });
document.addEventListener("drop", e => { e.preventDefault(); dz.classList.remove("over"); setPending([...e.dataTransfer.files]); });

$("uploadBtn").onclick = async () => {
  if (!pendingFiles.length) { toast("no files picked", false); return; }
  const dest = $("destInput").value.trim() || cwd;
  const fd = new FormData();
  for (const f of pendingFiles) fd.append("file", f);
  const prog = $("prog");
  prog.style.display = "block"; prog.value = 0;
  try {
    await new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/upload?dest=" + encodeURIComponent(dest));
      xhr.upload.onprogress = e => { if (e.lengthComputable) prog.value = e.loaded / e.total * 100; };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) resolve();
        else { try { reject(new Error(JSON.parse(xhr.responseText).error)); } catch { reject(new Error("upload failed (" + xhr.status + ")")); } }
      };
      xhr.onerror = () => reject(new Error("network error"));
      xhr.send(fd);
    });
    toast("uploaded " + pendingFiles.length + " file(s) → ~/" + dest);
    setPending([]); $("fileInput").value = ""; $("destInput").value = "";
    dz.classList.remove("visible");
    refresh();
  } catch (e) { toast(e.message, false); }
  finally { prog.style.display = "none"; }
};

/* ---------- boot ---------- */
async function boot() {
  try { await refresh(); }
  catch (e) { if (e.message !== "auth required") toast(e.message, false); }
}
boot();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # --- helpers ---
    def send_json(self, obj, status=200, extra_headers=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_error_json(self, msg, status=400):
        self.send_json({"error": msg}, status)

    def query(self):
        return urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)

    def read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length) or b"{}")

    def authed(self) -> bool:
        cookies = self.headers.get("Cookie", "")
        for part in cookies.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "fm_session" and hmac.compare_digest(v, SESSION_TOKEN):
                return True
        return False

    def client_ip(self) -> str:
        cf = self.headers.get("CF-Connecting-IP")
        if cf:
            return cf.strip()
        # Last XFF entry is appended by traefik and not client-controlled.
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[-1].strip()
        return self.client_address[0]

    def gate(self) -> bool:
        """Common access gate for API routes. Sends the response on failure."""
        if is_blocked(self.client_ip()):
            self.send_error_json("access denied", 401)
            return False
        if not self.authed():
            self.send_error_json("unauthorized", 401)
            return False
        return True

    # --- GET ---
    def do_GET(self):
        route = urllib.parse.urlparse(self.path).path
        try:
            if route == "/":
                body = INDEX_HTML.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return
            if route in ("/favicon.svg", "/logo.svg", "/favicon.ico"):
                try:
                    with open(os.path.join(APP_DIR, "logo.svg"), "rb") as f:
                        body = f.read()
                except OSError:
                    self.send_error_json("not found", 404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/svg+xml")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                self.wfile.write(body)
                return
            if not self.gate():
                return
            if route == "/api/list":
                self.handle_list()
            elif route == "/api/download":
                self.handle_download()
            elif route == "/api/raw":
                self.handle_raw()
            else:
                self.send_error_json("not found", 404)
        except PermissionError as e:
            self.send_error_json(str(e), 403)
        except FileNotFoundError:
            self.send_error_json("not found", 404)
        except Exception as e:
            self.send_error_json(str(e), 500)

    def handle_list(self):
        rel = self.query().get("path", [""])[0]
        full = safe_path(rel)
        if not os.path.isdir(full):
            raise FileNotFoundError
        entries = []
        for name in os.listdir(full):
            p = os.path.join(full, name)
            try:
                st = os.stat(p)
            except OSError:
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
            entries.append({
                "name": name,
                "is_dir": os.path.isdir(p),
                "size": st.st_size,
                "mtime": int(st.st_mtime),
            })
        du = shutil.disk_usage(ROOT)
        self.send_json({
            "entries": entries,
            "root": ROOT,
            "disk": {"total": du.total, "used": du.used, "free": du.free},
        })

    def handle_download(self):
        rel = self.query().get("path", [""])[0]
        full = safe_path(rel)
        if not os.path.isfile(full):
            raise FileNotFoundError
        size = os.path.getsize(full)
        fname = os.path.basename(full)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition",
                         "attachment; filename*=UTF-8''" + urllib.parse.quote(fname))
        self.send_header("Content-Length", str(size))
        self.end_headers()
        with open(full, "rb") as f:
            shutil.copyfileobj(f, self.wfile)

    def handle_raw(self):
        """Serve file content inline (for the viewer), with Range support."""
        rel = self.query().get("path", [""])[0]
        full = safe_path(rel)
        if not os.path.isfile(full):
            raise FileNotFoundError
        size = os.path.getsize(full)
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/"):
            ctype += "; charset=utf-8"

        start, end = 0, size - 1
        rng = self.headers.get("Range")
        m = re.match(r"bytes=(\d*)-(\d*)$", rng.strip()) if rng else None
        partial = False
        if m and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1))
                if m.group(2):
                    end = min(int(m.group(2)), size - 1)
            else:  # suffix range: last N bytes
                start = max(0, size - int(m.group(2)))
            if start >= size:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            partial = True

        length = end - start + 1
        self.send_response(206 if partial else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Disposition", "inline")
        if partial:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        with open(full, "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(65536, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)

    # --- POST ---
    def do_POST(self):
        route = urllib.parse.urlparse(self.path).path
        try:
            if route == "/api/login":
                self.handle_login()
                return
            if not self.gate():
                return
            if route == "/api/logout":
                self.send_json({"ok": True}, extra_headers={
                    "Set-Cookie": "fm_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"})
            elif route == "/api/upload":
                self.handle_upload()
            elif route == "/api/mkdir":
                self.handle_mkdir()
            elif route == "/api/delete":
                self.handle_delete()
            elif route == "/api/rename":
                self.handle_rename()
            else:
                self.send_error_json("not found", 404)
        except PermissionError as e:
            self.send_error_json(str(e), 403)
        except FileNotFoundError:
            self.send_error_json("not found", 404)
        except Exception as e:
            self.send_error_json(str(e), 500)

    def handle_login(self):
        ip = self.client_ip()
        data = self.read_json_body()
        supplied = str(data.get("password", ""))
        ok = hmac.compare_digest(supplied, PASSWORD)
        # Blocked IPs always get the same generic denial, even with the
        # correct password; failure counts are never revealed.
        if record_login(ip, ok) or not ok:
            self.send_error_json("access denied", 401)
            return
        cookie = (f"fm_session={SESSION_TOKEN}; Path=/; Max-Age=2592000; "
                  "HttpOnly; SameSite=Lax")
        self.send_json({"ok": True}, extra_headers={"Set-Cookie": cookie})

    def handle_mkdir(self):
        data = self.read_json_body()
        full = safe_path(data.get("path", ""))
        os.makedirs(full, exist_ok=True)
        self.send_json({"ok": True})

    def handle_delete(self):
        data = self.read_json_body()
        full = safe_path(data.get("path", ""))
        if full == ROOT:
            raise PermissionError("cannot delete root")
        if os.path.isdir(full) and not os.path.islink(full):
            shutil.rmtree(full)
        elif os.path.lexists(full):
            os.remove(full)
        else:
            raise FileNotFoundError
        self.send_json({"ok": True})

    def handle_rename(self):
        data = self.read_json_body()
        full = safe_path(data.get("path", ""))
        new_name = os.path.basename(str(data.get("new_name", "")).strip())
        if not new_name:
            self.send_error_json("new_name required")
            return
        if full == ROOT:
            raise PermissionError("cannot rename root")
        target = os.path.join(os.path.dirname(full), new_name)
        if os.path.exists(target):
            self.send_error_json("target already exists", 409)
            return
        os.rename(full, target)
        self.send_json({"ok": True})

    def handle_upload(self):
        dest_rel = self.query().get("dest", [""])[0]
        dest_dir = safe_path(dest_rel)
        os.makedirs(dest_dir, exist_ok=True)

        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_UPLOAD:
            self.rfile.read(65536)
            self.send_error_json("upload exceeds 1 GB per-request limit", 413)
            return
        if length > shutil.disk_usage(ROOT).free - 64 * 1024 * 1024:
            self.rfile.read(65536)
            self.send_error_json("not enough disk space", 507)
            return

        ctype = self.headers.get("Content-Type", "")
        m = re.search(r'boundary=("?)([^";]+)\1', ctype)
        if not m:
            self.send_error_json("expected multipart/form-data")
            return
        boundary = m.group(2).encode()

        saved = self._parse_multipart(self.rfile, length, boundary, dest_dir)
        if not saved:
            self.send_error_json("no files in request")
            return
        self.send_json({"ok": True, "saved": saved})

    def _parse_multipart(self, stream, length, boundary, dest_dir):
        delim = b"--" + boundary
        data = stream.read(length)  # capped at 1 GB by MAX_UPLOAD
        saved = []
        for part in data.split(delim):
            if part in (b"", b"--\r\n", b"--"):
                continue
            part = part.lstrip(b"\r\n")
            header_end = part.find(b"\r\n\r\n")
            if header_end == -1:
                continue
            headers = part[:header_end].decode(errors="replace")
            body = part[header_end + 4:]
            if body.endswith(b"\r\n"):
                body = body[:-2]
            fm = re.search(r'filename\*?="?([^";\r\n]+)"?', headers)
            if not fm or not fm.group(1):
                continue
            fname = os.path.basename(fm.group(1).strip())
            if not fname:
                continue
            with open(os.path.join(dest_dir, fname), "wb") as f:
                f.write(body)
            saved.append(fname)
        return saved


def cli(args):
    """Terminal management: python3 app.py blocked | unblock <ip>|--all"""
    cmd = args[0]
    with _sec_lock:
        data = _load_security()
        if cmd == "blocked":
            if not data["blocked"] and not data["attempts"]:
                print("no blocked IPs, no failed attempts")
                return
            for ip in data["blocked"]:
                print(f"BLOCKED  {ip}")
            for ip, n in data["attempts"].items():
                print(f"attempts {ip}: {n}")
        elif cmd == "unblock" and len(args) > 1:
            target = args[1]
            if target == "--all":
                data["blocked"] = []
                data["attempts"] = {}
                print("cleared all blocks and attempt counters")
            elif target in data["blocked"] or target in data["attempts"]:
                data["blocked"] = [ip for ip in data["blocked"] if ip != target]
                data["attempts"].pop(target, None)
                print(f"unblocked {target}")
            else:
                print(f"{target} is not blocked")
            _save_security(data)
        else:
            print("usage: app.py blocked | unblock <ip>|--all")


def main():
    if len(sys.argv) > 1:
        cli(sys.argv[1:])
        return
    if not PASSWORD:
        raise SystemExit("FM_PASSWORD must be set")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"FILER on :{PORT}, root={ROOT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
