import argparse
import asyncio
import ipaddress
import re
import socket
import ssl
import sys
import time
import random
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse


@dataclass(frozen=True)
class OpenPort:
    port: int
    service_hint: Optional[str] = None


@dataclass(frozen=True)
class RedirectFinding:
    port: int
    scheme: str
    status_code: int
    location: str
    target_host: str
    target_ips: Tuple[str, ...]


@dataclass(frozen=True)
class Socks5Proxy:
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None


def _parse_target(target: str) -> Tuple[str, Optional[int], str, str]:
    t = target.strip()
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", t):
        u = urlparse(t)
        host = u.hostname or ""
        port = u.port
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        scheme = (u.scheme or "http").lower()
        return host, port, scheme, path

    if "/" in t:
        t = t.split("/", 1)[0]

    if ":" in t and t.count(":") == 1 and not t.startswith("["):
        host_part, port_part = t.split(":", 1)
        try:
            return host_part, int(port_part), "http", "/"
        except ValueError:
            pass

    return t, None, "http", "/"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _resolve_host_to_ips(host: str) -> Tuple[str, ...]:
    if not host:
        return tuple()
    if _is_ip_literal(host):
        return (host,)

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return tuple()

    ips: List[str] = []
    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            ip = sockaddr[0]
        elif family == socket.AF_INET6:
            ip = sockaddr[0]
        else:
            continue
        if ip not in ips:
            ips.append(ip)
    return tuple(ips)


def _parse_proxies_file(path: str) -> List[Socks5Proxy]:
    proxies: List[Socks5Proxy] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                parts = line.split(":")
                if len(parts) < 2:
                    continue
                host = parts[0].strip()
                try:
                    port = int(parts[1].strip())
                except ValueError:
                    continue
                username = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else None
                password = parts[3].strip() if len(parts) >= 4 and parts[3].strip() else None
                proxies.append(Socks5Proxy(host=host, port=port, username=username, password=password))
    except FileNotFoundError:
        return []
    return proxies


async def _read_exact(reader: asyncio.StreamReader, n: int, timeout_s: float) -> bytes:
    return await asyncio.wait_for(reader.readexactly(n), timeout=timeout_s)


async def _socks5_connect(
    proxy: Socks5Proxy,
    dest_host: str,
    dest_port: int,
    timeout_s: float,
) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy.host, proxy.port),
            timeout=timeout_s,
        )
    except Exception:
        return False

    async def fail_close() -> bool:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        return False

    try:
        if proxy.username is not None and proxy.password is not None:
            writer.write(b"\x05\x02\x00\x02")
        else:
            writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        resp = await _read_exact(reader, 2, timeout_s)
        if resp[0] != 0x05:
            return await fail_close()
        method = resp[1]
        if method == 0x02:
            u = (proxy.username or "").encode("utf-8", errors="ignore")
            p = (proxy.password or "").encode("utf-8", errors="ignore")
            if len(u) > 255 or len(p) > 255:
                return await fail_close()
            writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            await asyncio.wait_for(writer.drain(), timeout=timeout_s)
            aresp = await _read_exact(reader, 2, timeout_s)
            if aresp[0] != 0x01 or aresp[1] != 0x00:
                return await fail_close()
        elif method == 0x00:
            pass
        else:
            return await fail_close()

        atyp: int
        addr_bytes: bytes
        if _is_ip_literal(dest_host):
            ip_obj = ipaddress.ip_address(dest_host)
            if ip_obj.version == 4:
                atyp = 0x01
                addr_bytes = socket.inet_pton(socket.AF_INET, dest_host)
            else:
                atyp = 0x04
                addr_bytes = socket.inet_pton(socket.AF_INET6, dest_host)
        else:
            host_b = dest_host.encode("idna", errors="ignore")
            if len(host_b) > 255:
                return await fail_close()
            atyp = 0x03
            addr_bytes = bytes([len(host_b)]) + host_b

        port_bytes = dest_port.to_bytes(2, "big", signed=False)
        req = b"\x05\x01\x00" + bytes([atyp]) + addr_bytes + port_bytes
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        head = await _read_exact(reader, 4, timeout_s)
        if head[0] != 0x05:
            return await fail_close()
        rep = head[1]
        atyp_r = head[3]

        if atyp_r == 0x01:
            await _read_exact(reader, 4, timeout_s)
        elif atyp_r == 0x04:
            await _read_exact(reader, 16, timeout_s)
        elif atyp_r == 0x03:
            ln = (await _read_exact(reader, 1, timeout_s))[0]
            await _read_exact(reader, ln, timeout_s)
        else:
            return await fail_close()
        await _read_exact(reader, 2, timeout_s)

        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        return rep == 0x00
    except Exception:
        return await fail_close()


async def _tcp_probe(
    ip: str,
    port: int,
    timeout_s: float,
    proxies: Optional[List[Socks5Proxy]] = None,
    proxy_strategy: str = "round-robin",
    rr_counter: Optional[List[int]] = None,
) -> bool:
    if proxies:
        if proxy_strategy == "random":
            proxy = random.choice(proxies)
        else:
            if rr_counter is None:
                rr_counter = [0]
            idx = rr_counter[0] % len(proxies)
            rr_counter[0] += 1
            proxy = proxies[idx]
        return await _socks5_connect(proxy=proxy, dest_host=ip, dest_port=port, timeout_s=timeout_s)

    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout_s)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


def _split_ports(port_range: str) -> Tuple[int, int]:
    s = port_range.strip()
    if "-" not in s:
        p = int(s)
        return p, p
    a, b = s.split("-", 1)
    start, end = int(a), int(b)
    if start < 1 or end < 1 or start > 65535 or end > 65535 or start > end:
        raise ValueError("Invalid port range")
    return start, end


async def scan_open_ports(
    ips: Iterable[str],
    port_start: int,
    port_end: int,
    concurrency: int,
    timeout_s: float,
    progress: bool = True,
    progress_label: str = "SCAN",
    proxies: Optional[List[Socks5Proxy]] = None,
    proxy_strategy: str = "round-robin",
) -> Dict[str, List[OpenPort]]:
    ip_list = list(ips)
    results: Dict[str, List[OpenPort]] = {ip: [] for ip in ip_list}
    total_ports = max(0, port_end - port_start + 1)
    total = len(ip_list) * total_ports

    q: asyncio.Queue[Tuple[str, int]] = asyncio.Queue()
    for ip in ip_list:
        for port in range(port_start, port_end + 1):
            q.put_nowait((ip, port))

    scanned = 0
    open_found = 0
    start_t = time.monotonic()
    last_render_t = 0.0
    lock = asyncio.Lock()
    rr_counter: List[int] = [0]

    def render_line(scanned_v: int, open_v: int) -> None:
        if not progress:
            return
        if not sys.stderr:
            return
        elapsed = max(0.001, time.monotonic() - start_t)
        rate = scanned_v / elapsed
        pct = (scanned_v / total * 100.0) if total else 100.0
        msg = (
            f"{progress_label} {pct:6.2f}%  scanned={scanned_v}/{total}  open={open_v}  rate={rate:,.0f}/s"
        )
        sys.stderr.write("\r" + msg[:200])
        sys.stderr.flush()

    async def maybe_render(force: bool = False) -> None:
        nonlocal last_render_t
        if not progress:
            return
        now = time.monotonic()
        if not force and (now - last_render_t) < 0.10:
            return
        last_render_t = now
        async with lock:
            render_line(scanned, open_found)

    async def worker() -> None:
        nonlocal scanned, open_found
        while True:
            try:
                ip, port = q.get_nowait()
            except asyncio.QueueEmpty:
                return
            ok = await _tcp_probe(
                ip,
                port,
                timeout_s,
                proxies=proxies,
                proxy_strategy=proxy_strategy,
                rr_counter=rr_counter,
            )
            if ok:
                results[ip].append(OpenPort(port=port))
                open_found += 1
            scanned += 1
            if scanned % 50 == 0:
                await maybe_render()

    workers = [asyncio.create_task(worker()) for _ in range(max(1, concurrency))]
    await asyncio.gather(*workers)

    await maybe_render(force=True)
    if progress and sys.stderr:
        sys.stderr.write("\n")
        sys.stderr.flush()

    for ip in ip_list:
        results[ip].sort(key=lambda p: p.port)
    return results


async def _http_head(
    ip: str,
    port: int,
    host_header: str,
    path: str,
    use_tls: bool,
    timeout_s: float,
) -> Tuple[Optional[int], Dict[str, str]]:
    ssl_ctx = None
    server_hostname = None
    if use_tls:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        server_hostname = host_header if not _is_ip_literal(host_header) else None

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ssl_ctx, server_hostname=server_hostname),
            timeout=timeout_s,
        )
    except Exception:
        return None, {}

    req = (
        f"HEAD {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "User-Agent: real-ip-scanner/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    )

    try:
        writer.write(req.encode("utf-8", errors="ignore"))
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(65536), timeout=timeout_s)
    except Exception:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        return None, {}

    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass

    try:
        text = raw.decode("iso-8859-1", errors="replace")
    except Exception:
        return None, {}

    header_blob = text.split("\r\n\r\n", 1)[0]
    lines = header_blob.split("\r\n")
    if not lines:
        return None, {}

    m = re.match(r"^HTTP/\d\.\d\s+(\d{3})", lines[0].strip())
    status = int(m.group(1)) if m else None

    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()

    return status, headers


def _extract_redirect_host(location: str, fallback_host: str) -> Optional[str]:
    loc = (location or "").strip()
    if not loc:
        return None
    if loc.startswith("//"):
        u = urlparse("http:" + loc)
        return u.hostname
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", loc):
        u = urlparse(loc)
        return u.hostname
    return fallback_host


async def analyze_redirects_for_ports(
    ips: Iterable[str],
    open_ports_by_ip: Dict[str, List[OpenPort]],
    original_host: str,
    path: str,
    timeout_s: float,
) -> List[RedirectFinding]:
    findings: List[RedirectFinding] = []

    async def check_one(ip: str, port: int, scheme: str, use_tls: bool) -> None:
        status, headers = await _http_head(
            ip=ip,
            port=port,
            host_header=original_host or ip,
            path=path,
            use_tls=use_tls,
            timeout_s=timeout_s,
        )
        if status is None:
            return
        location = headers.get("location")
        if not location:
            return
        if status < 300 or status > 399:
            return

        target_host = _extract_redirect_host(location, fallback_host=original_host or ip)
        if not target_host:
            return
        target_ips = _resolve_host_to_ips(target_host)
        findings.append(
            RedirectFinding(
                port=port,
                scheme=scheme,
                status_code=status,
                location=location,
                target_host=target_host,
                target_ips=target_ips,
            )
        )

    tasks: List[asyncio.Task[None]] = []
    for ip in ips:
        for p in open_ports_by_ip.get(ip, []):
            port = p.port
            tasks.append(asyncio.create_task(check_one(ip, port, "http", False)))
            tasks.append(asyncio.create_task(check_one(ip, port, "https", True)))

    if tasks:
        await asyncio.gather(*tasks)

    findings.sort(key=lambda f: (f.port, f.scheme, f.target_host))
    return findings


def _print_open_ports(open_ports_by_ip: Dict[str, List[OpenPort]]) -> None:
    for ip, ports in open_ports_by_ip.items():
        if not ports:
            continue
        ports_s = ",".join(str(p.port) for p in ports)
        print(f"{ip}: {ports_s}")


def _print_redirects(redirects: List[RedirectFinding]) -> None:
    for r in redirects:
        ips = ",".join(r.target_ips) if r.target_ips else ""
        print(f"port={r.port} scheme={r.scheme} status={r.status_code} location={r.location} target={r.target_host} ips={ips}")


async def main_async() -> int:
    ap = argparse.ArgumentParser(prog="real-ip-scanner")
    ap.add_argument("target", help="URL, domain, or IP")
    ap.add_argument("--ports", default="1-9000")
    ap.add_argument("--concurrency", type=int, default=800)
    ap.add_argument("--timeout", type=float, default=0.35)
    ap.add_argument("--depth", type=int, default=1, help="Redirect target scan depth (0 or 1)")
    ap.add_argument("--no-progress", action="store_true")
    ap.add_argument("--proxies-file", default="")
    ap.add_argument("--proxy-strategy", default="round-robin", choices=["round-robin", "random"])
    args = ap.parse_args()

    host, explicit_port, scheme, path = _parse_target(args.target)
    if not host:
        raise SystemExit("Invalid target")

    port_start, port_end = _split_ports(args.ports)
    if explicit_port is not None:
        port_start, port_end = explicit_port, explicit_port

    ips = _resolve_host_to_ips(host)
    if not ips:
        print("Could not resolve target to IPs")
        return 2

    proxies: List[Socks5Proxy] = []
    if args.proxies_file:
        proxies = _parse_proxies_file(args.proxies_file)
        if proxies:
            print(f"Using proxies: {len(proxies)}")

    print(f"Target host={host} ips={','.join(ips)} ports={port_start}-{port_end}")
    open_ports_by_ip = await scan_open_ports(
        ips=ips,
        port_start=port_start,
        port_end=port_end,
        concurrency=max(1, args.concurrency),
        timeout_s=max(0.05, args.timeout),
        progress=not args.no_progress,
        progress_label="PRIMARY",
        proxies=proxies or None,
        proxy_strategy=args.proxy_strategy,
    )

    print("OPEN_PORTS")
    _print_open_ports(open_ports_by_ip)

    redirects = await analyze_redirects_for_ports(
        ips=ips,
        open_ports_by_ip=open_ports_by_ip,
        original_host=host,
        path=path,
        timeout_s=max(0.1, args.timeout * 3),
    )

    print("REDIRECTS")
    _print_redirects(redirects)

    if args.depth <= 0:
        return 0

    redirect_target_ips: Set[str] = set()
    for r in redirects:
        for ip in r.target_ips:
            if ip and ip not in ips:
                redirect_target_ips.add(ip)

    if not redirect_target_ips:
        return 0

    print(f"REDIRECT_TARGET_SCAN ips={','.join(sorted(redirect_target_ips))} ports={port_start}-{port_end}")
    open_ports_redirect = await scan_open_ports(
        ips=sorted(redirect_target_ips),
        port_start=port_start,
        port_end=port_end,
        concurrency=max(1, args.concurrency),
        timeout_s=max(0.05, args.timeout),
        progress=not args.no_progress,
        progress_label="REDIRECT",
        proxies=proxies or None,
        proxy_strategy=args.proxy_strategy,
    )

    print("OPEN_PORTS_REDIRECT_TARGET")
    _print_open_ports(open_ports_redirect)

    return 0


def main() -> None:
    raise SystemExit(asyncio.run(main_async()))


if __name__ == "__main__":
    main()
