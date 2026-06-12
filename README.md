<p align="center">
  <img src="logo.svg" width="96" height="96" alt="FILER logo">
</p>

<h1 align="center">&gt;_ FILER</h1>

<p align="center">
  <b>Self-hosted VPS file manager in a single Python file. Zero dependencies. Terminal-style dashboard.</b>
</p>

<p align="center">
  <img alt="python" src="https://img.shields.io/badge/python-3.10%2B-00e5a0?style=flat-square&labelColor=000">
  <img alt="deps" src="https://img.shields.io/badge/dependencies-0-00e5a0?style=flat-square&labelColor=000">
  <img alt="size" src="https://img.shields.io/badge/single%20file-app.py-00e5a0?style=flat-square&labelColor=000">
</p>

---

FILER turns any directory on your server into a sharp, black, password-protected web dashboard — browse, view, upload, download, rename and delete files from the browser. The whole thing is one stdlib-only Python file: no pip install, no node_modules, no framework.

## Features

- **Full navigation** over a configurable root — breadcrumbs, sidebar quick access, sortable columns, filename filter, dotfiles toggle
- **File viewer** — text/code with binary detection, images, video & audio (HTTP Range / seeking supported), PDF — all inline in a fullscreen modal
- **Upload anywhere** — drag & drop, multi-file, progress bar, optional destination path override (folders auto-created)
- **Manage** — download, rename, delete (recursive for folders), create nested folders
- **Live disk meter** and status bar
- **Auth** — password gate with a stateless HMAC session cookie (30 days)
- **Silent brute-force lockout** — 3 failed logins permanently block the IP; every denial returns the same generic message so attackers learn nothing; blocked IPs are refused even with the correct password; unblock is terminal-only
- **Hardened** — path-traversal protection, 1 GB per-request upload cap, free-disk-space guard, real client IP via `CF-Connecting-IP` / trusted XFF hop

## Quick start

```bash
FM_PASSWORD=changeme FM_STORAGE=/srv/files FM_PORT=9090 python3 app.py
```

or with Docker:

```bash
docker run -d --name filer --restart always \
  -p 9090:9090 -u 1000:1000 \
  -v /srv/files:/srv/files \
  -v "$PWD":/opt/filer \
  -e FM_STORAGE=/srv/files \
  -e FM_PASSWORD=changeme \
  python:3.12-alpine python3 /opt/filer/app.py
```

Open `http://your-host:9090`, enter the password, done.

## Configuration

| Env var            | Default                                  | Purpose                              |
| ------------------ | ---------------------------------------- | ------------------------------------ |
| `FM_PASSWORD`      | — (required)                             | Dashboard password                   |
| `FM_STORAGE`       | `/home/david`                            | Root directory served                |
| `FM_PORT`          | `9090`                                   | Listen port                          |
| `FM_SECURITY_FILE` | `/home/david/filemanager/security.json`  | Block/attempt state (survives restarts) |

## Managing blocked IPs

Lockouts can only be lifted from the server terminal — there is no web escape hatch:

```bash
python3 app.py blocked          # list blocked IPs + attempt counters
python3 app.py unblock 1.2.3.4  # unblock one IP
python3 app.py unblock --all    # clear everything
```

Changes take effect immediately, no restart required.

## API

| Method | Route           | Description                            |
| ------ | --------------- | -------------------------------------- |
| POST   | `/api/login`    | `{password}` → session cookie          |
| POST   | `/api/logout`   | clear session                          |
| GET    | `/api/list`     | `?path=` → entries + disk stats        |
| GET    | `/api/download` | `?path=` → attachment                  |
| GET    | `/api/raw`      | `?path=` → inline content, Range-aware |
| POST   | `/api/upload`   | `?dest=` multipart upload              |
| POST   | `/api/mkdir`    | `{path}`                               |
| POST   | `/api/delete`   | `{path}` (recursive for dirs)          |
| POST   | `/api/rename`   | `{path, new_name}`                     |

All routes except `/`, the favicon and `/api/login` require the session cookie.

## Reverse proxy

FILER speaks plain HTTP — put it behind traefik / nginx / Cloudflare for TLS. Example traefik labels are in the docker run history of this repo's deployment. Client IPs for the lockout are taken from `CF-Connecting-IP` first, then the proxy-appended `X-Forwarded-For` hop.

---

<p align="center">
  built by <b>David</b> · <a href="https://x.com/davidpereishim">X&nbsp;@davidpereishim</a>
</p>
