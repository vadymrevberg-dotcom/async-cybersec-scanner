
"""
Extended security scanner.
- Console output and HTML report: Polish (academic style)
- JSON report and code comments: English
"""

import asyncio
import ssl
import socket
import json
import html
from datetime import datetime
from typing import Dict, Any, List, Optional

import aiohttp
import idna

# ---------------------------
# Configuration lists
# ---------------------------
CONNECT_TIMEOUT = 5
HTTP_TIMEOUT = aiohttp.ClientTimeout(total=10)

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "expect-ct",
    "set-cookie",
    "access-control-allow-origin",
]

COMMON_PATHS = [
    "/admin",
    "/login",
    "/backup",
    "/config",
    "/test",
    "/debug",
    "/private",
    "/old",
    "/uploads",
    "/files",
    "/.env",
    "/.git",
    "/backup.zip",
    "/db.sql",
]

WEAK_CIPHERS = [
    "RC4", "RC4-MD5", "RC4-SHA",
    "3DES", "DES", "DES-CBC3-SHA",
    "NULL", "EXPORT", "EXP",
    "MD5", "SEED",
]

# ---------------------------
# HTTP helpers
# ---------------------------

async def fetch_http_info(session: aiohttp.ClientSession, host: str) -> Dict[str, Any]:
    """
    Fetch HTTPS headers and status; also detect simple HTTP -> redirect header.
    """
    result = {"status": None, "headers": {}, "redirect": None, "error": None}
    https_url = f"https://{host}/"
    http_url = f"http://{host}/"

    try:
        async with session.get(https_url, timeout=HTTP_TIMEOUT, allow_redirects=True) as resp:
            result["status"] = resp.status
            headers = {k.lower(): v for k, v in resp.headers.items()}
            result["headers"] = {h: headers.get(h) for h in SECURITY_HEADERS if headers.get(h)}
    except Exception as e:
        result["error"] = f"HTTPS error: {e}"

    try:
        async with session.get(http_url, timeout=HTTP_TIMEOUT, allow_redirects=False) as resp:
            if resp.status in (301, 302, 307, 308):
                result["redirect"] = resp.headers.get("Location")
    except Exception:
        pass

    return result


async def check_http_redirect(host: str) -> str:
    """
    Check if http://host performs redirect to https://host
    Returns Polish textual conclusion.
    """
    url = f"http://{host}/"
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=HTTP_TIMEOUT, allow_redirects=False) as resp:
                status = resp.status
                loc = resp.headers.get("Location", "")
                if status in (301, 302, 307, 308):
                    if isinstance(loc, str) and loc.startswith("https://"):
                        return "[OK] Poprawne przekierowanie HTTP → HTTPS"
                    else:
                        return f"[!] Wykryto przekierowanie, lecz nie na HTTPS → {loc}"
                return "[!] Brak przekierowania HTTP → HTTPS"
    except Exception as e:
        return f"[ERROR] Brak dostępu do HTTP: {e}"


async def scan_common_paths(host: str) -> List[dict]:
    """
    Check common paths on HTTPS (async).
    """
    results = []
    base = f"https://{host}"
    async with aiohttp.ClientSession() as session:
        tasks = []
        for path in COMMON_PATHS:
            url = base + path

            async def check(path_url=url, path_name=path):
                try:
                    async with session.get(path_url, timeout=HTTP_TIMEOUT, allow_redirects=False) as resp:
                        return {"path": path_name, "status": resp.status}
                except Exception:
                    return {"path": path_name, "status": None}

            tasks.append(asyncio.create_task(check()))
        results = await asyncio.gather(*tasks)
    return results

# ---------------------------
# TLS / certificate extraction
# ---------------------------

def get_tls_info(host: str) -> Dict[str, Any]:
    """
    Synchronous TLS info extraction (suitable for running in executor).
    """
    info = {
        "version": None,
        "cipher": None,
        "cert_raw": None,
        "cert_parsed": None,
        "cert_days_left": None,
        "error": None,
    }

    try:
        host_idna = idna.encode(host).decode()
    except Exception:
        host_idna = host

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host_idna, 443), timeout=CONNECT_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host_idna) as ssock:
                info["version"] = ssock.version()
                info["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
                info["cert_raw"] = ssock.getpeercert()
    except Exception as e:
        info["error"] = str(e)
        return info

    cert = info["cert_raw"]
    if cert:
        parsed = {}
        try:
            parsed["issuer"] = " ".join("=".join(p) for rdn in cert.get("issuer", []) for p in rdn)
            parsed["subject"] = " ".join("=".join(p) for rdn in cert.get("subject", []) for p in rdn)
            parsed["san"] = [v for (k, v) in cert.get("subjectAltName", []) if k.lower() == "dns"]
            parsed["notBefore"] = cert.get("notBefore")
            parsed["notAfter"] = cert.get("notAfter")
        except Exception:
            parsed = {"issuer": None, "subject": None, "san": [], "notBefore": None, "notAfter": None}
        info["cert_parsed"] = parsed

        try:
            if cert.get("notAfter"):
                expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                now = datetime.utcnow()
                info["cert_days_left"] = (expires - now).days
        except Exception:
            pass

    return info

# ---------------------------
# Analysers
# ---------------------------

def analyze_hsts(headers: dict) -> str:
    hsts = headers.get("strict-transport-security")
    if not hsts:
        return "[!] Brak nagłówka HSTS — zwiększone ryzyko ataku typu downgrade"
    res = "[OK] Nagłówek HSTS obecny"
    if "includesubdomains" not in hsts.lower():
        res += " (⚠ bez includeSubDomains)"
    if "preload" not in hsts.lower():
        res += " (⚠ preload nie ustawiony)"
    return res

def analyze_cipher(cipher: Optional[str]) -> str:
    if not cipher:
        return "[!] Nie można ustalić szyfru TLS"
    for weak in WEAK_CIPHERS:
        if weak.upper() in cipher.upper():
            return f"[!] Wykryto słaby szyfr: {cipher} — niezalecany"
    return f"[OK] Współczesny szyfr: {cipher}"

def analyze_cors(headers: dict) -> str:
    origin = headers.get("access-control-allow-origin")
    if origin is None:
        return "[OK] Brak nagłówka CORS — domyślnie bezpiecznie"
    if origin == "*":
        return "[!] Niebezpieczna konfiguracja CORS: Access-Control-Allow-Origin: *"
    return f"[OK] Ograniczony CORS: {origin}"

def analyze_cookies(headers: dict) -> List[str]:
    results = []
    cookies = headers.get("set-cookie")
    if not cookies:
        return ["[OK] Brak ciasteczek lub nie są wysyłane"]
    parts = cookies.split(",")
    for cookie in parts:
        cookie = cookie.strip()
        if not cookie:
            continue
        text = f"Cookie: {cookie}"
        if "secure" not in cookie.lower():
            results.append(f"[!] Brak flagi Secure — ciasteczko podatne na przechwycenie ({text})")
        else:
            results.append(f"[OK] Flaga Secure ustawiona ({text})")
        if "httponly" not in cookie.lower():
            results.append(f"[!] Brak flagi HttpOnly — XSS może wykraść ciasteczko ({text})")
        else:
            results.append(f"[OK] Flaga HttpOnly ustawiona ({text})")
        if "samesite" not in cookie.lower():
            results.append(f"[!] Brak SameSite — ryzyko CSRF ({text})")
        else:
            results.append(f"[OK] SameSite ustawiony ({text})")
    return results

def analyze_csp(headers: dict) -> List[str]:
    csp = headers.get("content-security-policy")
    results = []
    if not csp:
        return ["[!] Brak nagłówka CSP — potencjalna podatność na XSS"]
    csp_lower = csp.lower()
    if "unsafe-inline" in csp_lower:
        results.append("[!] Znaleziono unsafe-inline — dozwolone inline scripts")
    if "unsafe-eval" in csp_lower:
        results.append("[!] Znaleziono unsafe-eval — dozwolone eval()")
    if "*" in csp_lower:
        results.append("[!] Wykryto '*' w polityce — dozwolone wszystkie źródła")
    if "default-src" not in csp_lower:
        results.append("[!] Brak default-src — polityka niekompletna")
    if "script-src" not in csp_lower:
        results.append("[!] Brak script-src — kontrola JS nieobecna")
    if not results:
        results.append("[OK] CSP wygląda na poprawną")
    return results

# ---------------------------
# Scoring
# ---------------------------

def calculate_security_score(report: Dict[str, Any]) -> Dict[str, Any]:
    score = 100
    issues: List[str] = []

    if "[OK]" not in str(report.get("http_redirect", "")):
        score -= 10
        issues.append("Brak poprawnego przekierowania HTTP → HTTPS")

    if "[OK]" not in str(report.get("hsts", "")):
        score -= 10
        issues.append("Brak nagłówka HSTS")

    if "[OK]" not in str(report.get("cors", "")):
        score -= 5
        issues.append("Problem z konfiguracją CORS")

    for c in report.get("cookies", []):
        if "[!]" in c:
            score -= 5
            issues.append(f"Ciasteczko: {c}")

    for c in report.get("csp", []):
        if "[!]" in c:
            score -= 10
            issues.append(f"CSP: {c}")

    tls_ver = str(report.get("tls", {}).get("version", ""))
    if "1.0" in tls_ver or "1.1" in tls_ver:
        score -= 25
        issues.append("Przestarzały protokół TLS")
    elif "1.2" in tls_ver:
        score -= 5
        issues.append("Używany TLS 1.2 — zalecany TLS 1.3")

    if "słab" in str(report.get("cipher_analysis", "")).lower() or "weak" in str(report.get("cipher_analysis", "")).lower() or "[!]" in str(report.get("cipher_analysis", "")):
        score -= 15
        issues.append("Wykryto słaby szyfr")

    days = report.get("tls", {}).get("cert_days_left")
    if isinstance(days, int):
        if days < 0:
            score -= 30
            issues.append("Certyfikat wygasł")
        elif days < 30:
            score -= 15
            issues.append("Certyfikat wkrótce wygaśnie")

    for item in report.get("paths", []):
        if item.get("status") == 200:
            score -= 10
            issues.append(f"Otwarty katalog: {item.get('path')}")

    score = max(0, min(100, score))

    if score >= 90:
        level = "Bardzo dobrze"
    elif score >= 75:
        level = "Dobrze"
    elif score >= 60:
        level = "Umiarkowanie"
    else:
        level = "Słabo"

    return {"score": score, "level": level, "issues": issues}

# ---------------------------
# Main scan flow
# ---------------------------

async def scan_host(host: str) -> Dict[str, Any]:
    report = {
        "host": host,
        "http": None,
        "tls": None,
        "http_redirect": None,
        "hsts": None,
        "cors": None,
        "cookies": None,
        "csp": None,
        "paths": None,
        "cipher_analysis": None,
        "score": None
    }

    async with aiohttp.ClientSession() as session:
        report["http"] = await fetch_http_info(session, host)
        report["hsts"] = analyze_hsts(report["http"].get("headers") or {})
        report["cors"] = analyze_cors(report["http"].get("headers") or {})
        report["cookies"] = analyze_cookies(report["http"].get("headers") or {})
        report["csp"] = analyze_csp(report["http"].get("headers") or {})

    report["paths"] = await scan_common_paths(host)
    report["http_redirect"] = await check_http_redirect(host)

    loop = asyncio.get_running_loop()
    report["tls"] = await loop.run_in_executor(None, get_tls_info, host)
    report["cipher_analysis"] = analyze_cipher(report["tls"].get("cipher"))

    report["score"] = calculate_security_score(report)
    return report

async def scan_many(hosts: List[str], concurrency: int = 10) -> List[Dict[str, Any]]:
    sem = asyncio.Semaphore(concurrency)
    results: List[Dict[str, Any]] = []

    async def worker(h):
        async with sem:
            return await scan_host(h)

    tasks = [asyncio.create_task(worker(h)) for h in hosts]
    for t in asyncio.as_completed(tasks):
        results.append(await t)
    return results

# ---------------------------
# Presentation & reports 
# ---------------------------

def pretty_print(report: Dict[str, Any]):
    """
    Polish, academic-style console output.
    """
    print("\n" + "=" * 50)
    print(f"Host: {report.get('host')}")
    print("=" * 50)

    http = report.get("http", {})
    tls = report.get("tls", {})

    print("\n[ Analiza HTTP ]")
    print("Status odpowiedzi:", http.get("status"))
    print("Nagłówki bezpieczeństwa:", http.get("headers"))
    print("Przekierowanie HTTP → HTTPS:", report.get("http_redirect"))
    print("HSTS:", report.get("hsts"))
    print("CORS:", report.get("cors"))

    print("\n[ Analiza ciasteczek ]")
    for c in report.get("cookies", []):
        print(" ", c)

    print("\n[ Analiza CSP ]")
    for c in report.get("csp", []):
        print(" ", c)

    print("\n[ Sprawdzenie popularnych ścieżek ]")
    for item in report.get("paths", []):
        status = item.get("status")
        path = item.get("path")
        if status == 200:
            print(f"⚠ Otwarty zasób: {path} (200 OK) — potencjalna podatność")
        elif status == 403:
            print(f"• Zasób istnieje, dostęp zabroniony: {path} (403)")
        elif status is None:
            print(f"• Błąd sprawdzania: {path}")
        else:
            print(f"• {path} → status {status}")

    print("\n[ Analiza TLS i certyfikatu ]")
    print("Wersja TLS:", tls.get("version"))
    print("Szyfr:", tls.get("cipher"))
    print("Ocena szyfru:", report.get("cipher_analysis"))
    print("Błędy TLS:", tls.get("error"))

    if tls.get("cert_parsed"):
        print("\nInformacje o certyfikacie:")
        c = tls["cert_parsed"]
        print(" Issuer:", c.get("issuer"))
        print(" Subject:", c.get("subject"))
        print(" SAN:", ", ".join(c.get("san", [])))
        print(" NotAfter:", c.get("notAfter"))
        print(" Days left:", tls.get("cert_days_left"))

    print("\n[ Ocena bezpieczeństwa ]")
    s = report.get("score", {})
    print("Wynik:", s.get("score"))
    print("Poziom:", s.get("level"))
    print("Zidentyfikowane problemy:")
    for i in s.get("issues", []):
        print(" -", i)
    print()

def save_json_report(report: Dict[str, Any], filename: str):
    """
    Save JSON (kept in English structure).
    """
    try:
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4, ensure_ascii=False)
        
    except Exception as e:
        print(f"[!] Error saving JSON report: {e}")

def save_html_report(report: Dict[str, Any], filename: str):
    """
    Produce a polished HTML report (Polish text).
    """
    def safe(x):
        if x is None:
            return ""
        if isinstance(x, (dict, list)):
            return html.escape(json.dumps(x, indent=4, ensure_ascii=False))
        return html.escape(str(x))

    host = report.get("host", "unknown")
    generated = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    score = report.get("score", {}) or {}

    html_code = f"""<!doctype html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ocena konfiguracji bezpieczeństwa serwera WWW — {html.escape(host)}</title>
<style>
:root{{ --bg:#f6f7fb; --card:#ffffff; --muted:#6b6f76; --ok:#2e7d32; --warn:#ef6c00; --danger:#c62828; --accent:#1976d2; --mono:#f0f0f0; }}
body{{ font-family:Arial,Helvetica,sans-serif; background:var(--bg); margin:0; padding:24px; color:#222; }}
.container{{ max-width:1100px; margin:0 auto; }}
.header{{ display:flex; align-items:center; gap:12px; margin-bottom:12px; }}
.title{{ font-size:20px; font-weight:700; }}
.card{{ background:var(--card); padding:14px; border-radius:10px; box-shadow:0 6px 18px rgba(0,0,0,0.06); margin-bottom:12px; }}
.kv{{ width:100%; border-collapse:collapse; }}
.kv th{{ text-align:left; padding:8px; width:240px; background:#fafafa; color:var(--muted); font-weight:600; }}
.kv td{{ padding:8px; vertical-align:top; }}
/* .mono: allow wrapping long lines, but keep monospace-like look */
.mono{{ background:var(--mono); padding:10px; border-radius:6px; white-space:pre-wrap; overflow-wrap:anywhere; word-break:break-word; max-height:360px; overflow:auto; font-family:monospace; font-size:13px; }}
.score-circle{{ width:64px; height:64px; border-radius:999px; display:flex; align-items:center; justify-content:center; font-size:20px; font-weight:700; border:4px solid #2e7d32; color:#2e7d32; }}
.issue{{ 
    padding:8px; 
    background:#fff7f7; 
    border-left:4px solid var(--danger); 
    margin-bottom:8px; 
    border-radius:6px;

    
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
}}
.footer{{ margin-top:18px; color:var(--muted); font-size:13px; }}
.grid{{ display:grid; grid-template-columns: 1fr 360px; gap:14px; }}
@media (max-width:900px){{ .grid{{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="title">Ocena konfiguracji bezpieczeństwa serwera WWW</div>
    <div style="margin-left:auto;color:var(--muted);font-size:13px">Host: <b>{html.escape(host)}</b> · wygenerowano: {generated}</div>
  </div>

  <div class="grid">

    <div>
      <div class="card">
        <h3>Podstawowe informacje i ocena</h3>
        <div style="display:flex;gap:12px;align-items:center">
          <div class="score-circle">{safe(score.get('score'))}</div>
          <div>
            <div style="font-weight:700">Poziom: {html.escape(str(score.get('level','')))}</div>
            <div style="margin-top:6px;color:var(--muted)">Lista problemów poniżej</div>
          </div>
        </div>
      </div>

      <div class="card">
        <h3>Analiza HTTP</h3>
        <table class="kv">
          <tr><th>Status odpowiedzi</th><td>{safe(report.get('http',{}).get('status'))}</td></tr>
          <tr><th>Przekierowanie (HTTP)</th><td><div class="mono">{safe(report.get('http_redirect'))}</div></td></tr>
          <tr><th>HSTS</th><td>{safe(report.get('hsts'))}</td></tr>
          <tr><th>CORS</th><td>{safe(report.get('cors'))}</td></tr>
          <tr><th>Nagłówki bezpieczeństwa</th><td><div class="mono">{safe(report.get('http',{}).get('headers'))}</div></td></tr>
        </table>
      </div>

      <div class="card">
        <h3>Analiza CSP</h3>
        <div class="mono">{safe(report.get('csp'))}</div>
      </div>

      <div class="card">
        <h3>Ciasteczka (Set-Cookie)</h3>
        <div class="mono">{safe(report.get('cookies'))}</div>
      </div>

      <div class="card">
        <h3>Sprawdzenie popularnych ścieżek</h3>
        <div class="mono">{safe(report.get('paths'))}</div>
      </div>

    </div>

    <div>
      <div class="card">
        <h3>TLS / Certyfikat</h3>
        <table class="kv">
          <tr><th>Wersja TLS</th><td>{safe(report.get('tls',{}).get('version'))}</td></tr>
          <tr><th>Szyfr</th><td>{safe(report.get('tls',{}).get('cipher'))}</td></tr>
          <tr><th>Ocena szyfru</th><td>{safe(report.get('cipher_analysis'))}</td></tr>
          <tr><th>Data wygaśnięcia</th><td>{safe((report.get('tls',{}).get('cert_parsed') or {}).get('notAfter'))}</td></tr>
          <tr><th>Dni do wygaśnięcia</th><td>{safe(report.get('tls',{}).get('cert_days_left'))}</td></tr>
        </table>
      </div>

      <div class="card">
        <h3>Szczegóły certyfikatu</h3>
        <div class="mono">{safe(report.get('tls',{}).get('cert_parsed'))}</div>
      </div>

      <div class="card">
        <h3>Zidentyfikowane problemy</h3>
        <div>
          {"".join(f"<div class='issue'>{html.escape(str(x))}</div>" for x in (score.get('issues') or [])) or '<div class="mono">Brak krytycznych problemów</div>'}
        </div>
      </div>
    </div>

  </div>

  <div class="footer">
  </div>
</div>
</body>
</html>
"""

    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html_code)
    except Exception as e:
        print(f"[!] Błąd przy zapisie HTML: {e}")

# ---------------------------
# CLI entrypoint
# ---------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Advanced HTTPS security scanner")
    parser.add_argument("hosts", nargs="+", help="Domain(s) to scan (example.com)")
    parser.add_argument("--concurrency", type=int, default=10, help="Concurrency for async requests")
    args = parser.parse_args()

    loop = asyncio.get_event_loop()
    reports = loop.run_until_complete(scan_many(args.hosts, concurrency=args.concurrency))

    for r in reports:
        pretty_print(r)

        
        json_filename = f"report-{r['host']}.json"
        try:
            save_json_report(r, json_filename)
            print(f"[+] JSON raport saved: {json_filename}")
        except Exception as e:
            print(f"[!] Error saving JSON report: {e}")

        
        html_filename = f"report-{r['host']}.html"
        try:
            save_html_report(r, html_filename)
            print(f"[+] HTML raport zapisany: {html_filename}")
        except Exception as e:
            print(f"[!] Błąd zapisu HTML: {e}")

