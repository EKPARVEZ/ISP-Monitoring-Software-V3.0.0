"""Small, dependency-light helpers: validation, formatting, ping, DNS, GeoIP."""
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout

try:
    from ping3 import ping as _ping3
except ImportError:  # pragma: no cover
    _ping3 = None

_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


# ----------------------------------------------------------------- converters
def to_bool(v, default=False):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("true", "yes", "1", "on")
    if isinstance(v, (int, float)):
        return bool(v)
    return default


def to_int(v, default=0):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def to_float(v, default=0.0):
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return default


# ----------------------------------------------------------------- validators
def valid_host(value):
    """IPv4 / IPv6 address or DNS hostname."""
    value = (value or "").strip()
    if not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(_HOST_RE.match(value))


def valid_port(value):
    p = to_int(value, -1)
    return 1 <= p <= 65535


def is_private_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
            or a.is_reserved or a.is_unspecified
            or (a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10")))


# ----------------------------------------------------------------- formatting
def human_bytes(b):
    b = float(b or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024 or unit == "TB":
            return f"{b:.0f} {unit}" if unit == "B" else f"{b:.2f} {unit}"
        b /= 1024


def human_bps(bps):
    bps = float(bps or 0)
    for unit, div in (("Gbps", 1e9), ("Mbps", 1e6), ("Kbps", 1e3)):
        if bps >= div:
            return f"{bps / div:.2f} {unit}"
    return f"{bps:.0f} bps"


# ----------------------------------------------------------------------- ping
def icmp_ping(host, timeout=2.0):
    """Return latency in milliseconds, or None when unreachable.

    ping3 returns ``None`` on timeout and ``False`` on error (e.g. no permission
    for ICMP sockets). The old code treated ``False`` as "online, 0 ms". Here a
    ``False`` falls back to the system ``ping`` binary.
    """
    if not valid_host(host):
        return None
    result = None
    if _ping3 is not None:
        try:
            result = _ping3(host, timeout=timeout, unit="ms")
        except Exception:
            result = False
        if isinstance(result, (int, float)) and result is not False and result is not None:
            return round(float(result), 2)
        if result is None:
            return None
    # fallback: system ping (ping3 unusable)
    exe = shutil.which("ping")
    if not exe:
        return None
    try:
        flag = ["-6"] if ":" in host else []
        out = subprocess.run([exe, "-c", "1", "-W", str(max(1, int(timeout))), *flag, host],
                             capture_output=True, text=True, timeout=timeout + 2)
        if out.returncode != 0:
            return None
        m = re.search(r"time[=<]([\d.]+)\s*ms", out.stdout)
        return round(float(m.group(1)), 2) if m else 0.1
    except Exception:
        return None


def tcp_check(host, port, timeout=2.0):
    """Return connect latency in ms or None."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return round((time.perf_counter() - t0) * 1000, 2)
    except OSError:
        return None


# ------------------------------------------------------------------ DNS / GeoIP
_dns_cache = {}
_geo_cache = {}
_lat_cache = {}
_cache_lock = threading.Lock()
_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="net")
CACHE_MAX = 5000
DNS_TTL = 3600
GEO_TTL = 24 * 3600


def _trim(cache):
    if len(cache) > CACHE_MAX:
        for k in list(cache.keys())[: CACHE_MAX // 5]:
            cache.pop(k, None)


def _rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "—"


def resolve_many(ips, timeout=3.0):
    """Reverse-DNS a list of IPs concurrently with a hard overall timeout.

    Does NOT touch ``socket.setdefaulttimeout`` (the old code did, which silently
    forced a 2 s timeout on every other socket in the process, including the
    RouterOS API connections).
    """
    now = time.time()
    out, futs = {}, {}
    for ip in ips:
        c = _dns_cache.get(ip)
        if c and now - c[1] < DNS_TTL:
            out[ip] = c[0]
        elif is_private_ip(ip):
            out[ip] = "LAN"
        else:
            futs[ip] = _pool.submit(_rdns, ip)
    deadline = time.time() + timeout
    for ip, f in futs.items():
        try:
            name = f.result(timeout=max(0.05, deadline - time.time()))
        except (FutTimeout, Exception):
            name = "—"
        out[ip] = name
        with _cache_lock:
            _dns_cache[ip] = (name, now)
            _trim(_dns_cache)
    return out


def geoip_many(ips):
    """Country lookup via ip-api.com batch endpoint (free tier, plain HTTP)."""
    now = time.time()
    need = [ip for ip in ips if not is_private_ip(ip)
            and not (_geo_cache.get(ip) and now - _geo_cache[ip][1] < GEO_TTL)]
    for i in range(0, len(need), 100):
        chunk = need[i:i + 100]
        try:
            payload = json.dumps([{"query": ip, "fields": "query,country,countryCode,status"} for ip in chunk]).encode()
            req = urllib.request.Request("http://ip-api.com/batch", data=payload,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                data = json.loads(r.read())
            for item in data:
                q = item.get("query", "")
                if item.get("status") == "success":
                    cc, country = item.get("countryCode", ""), item.get("country", "")
                    val = f"{country} ({cc})" if cc else (country or "Unknown")
                else:
                    val = "Unknown"
                with _cache_lock:
                    _geo_cache[q] = (val, now)
        except Exception:
            break  # offline / rate-limited: leave blanks, retry next poll
    with _cache_lock:
        _trim(_geo_cache)
    return {ip: ("LAN" if is_private_ip(ip) else (_geo_cache.get(ip) or ("—", 0))[0]) for ip in ips}


def latency_many(ips, ttl=300):
    now = time.time()
    out, futs = {}, {}
    for ip in ips:
        c = _lat_cache.get(ip)
        if is_private_ip(ip):
            out[ip] = "LAN"
        elif c and now - c[1] < ttl:
            out[ip] = c[0]
        else:
            futs[ip] = _pool.submit(icmp_ping, ip, 1.0)
    deadline = time.time() + 4
    for ip, f in futs.items():
        try:
            v = f.result(timeout=max(0.05, deadline - time.time()))
            res = f"{v:.1f} ms" if v is not None else "timeout"
        except Exception:
            res = "—"
        out[ip] = res
        with _cache_lock:
            _lat_cache[ip] = (res, now)
            _trim(_lat_cache)
    return out
