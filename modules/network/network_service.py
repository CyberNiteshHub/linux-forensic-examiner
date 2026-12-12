"""Module 07: Linux Network Forensics — Service (Scapy + TShark + Config Parsers)."""

from __future__ import annotations

import re
import shutil
import struct
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 9001, 9050, 5555, 12345}

_DNS_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
}


def _extract_tls_sni(payload: bytes) -> str:
    """Extract Server Name Indication (SNI) from a TLS ClientHello record without decrypting."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        pos = 43  # Skip record header (5) + handshake header (4) + version (2) + random (32)
        if pos >= len(payload):
            return ""
        sess_len = payload[pos]
        pos += 1 + sess_len
        if pos + 2 > len(payload):
            return ""
        cs_len = struct.unpack_from(">H", payload, pos)[0]
        pos += 2 + cs_len
        if pos >= len(payload):
            return ""
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return ""
        ext_end = pos + 2 + struct.unpack_from(">H", payload, pos)[0]
        pos += 2
        while pos + 4 <= min(ext_end, len(payload)):
            ext_type, ext_len = struct.unpack_from(">HH", payload, pos)
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= len(payload):
                # server_name_list: 2-byte list len, 1-byte name type (0=host_name), 2-byte name len
                name_type = payload[pos + 2]
                name_len = struct.unpack_from(">H", payload, pos + 3)[0]
                if name_type == 0 and pos + 5 + name_len <= len(payload):
                    return payload[pos + 5 : pos + 5 + name_len].decode("ascii", errors="replace")
            pos += ext_len
    except Exception:
        pass
    return ""


def analyze_pcap(pcap_path: Path, max_packets: int = 5000) -> dict[str, Any]:
    """Parse PCAP/PCAPNG file using Scapy without modifying the original capture."""
    try:
        from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, Raw, rdpcap  # type: ignore
        try:
            from scapy.layers.inet6 import IPv6  # type: ignore
        except ImportError:
            IPv6 = None  # type: ignore
    except ImportError as exc:
        return {"error": f"Scapy not installed: {exc}", "packets": [], "dns": [], "http": [], "tls": [], "conversations": [], "endpoints": [], "protocols": {}, "suspicious": []}

    packets_out: list[dict[str, Any]] = []
    dns_queries: list[dict[str, Any]] = []
    http_events: list[dict[str, Any]] = []
    tls_events: list[dict[str, Any]] = []
    conversations: dict[tuple[str, str, str], dict[str, Any]] = {}
    endpoints: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    suspicious: list[dict[str, Any]] = []

    try:
        pkts = rdpcap(str(pcap_path), count=max_packets + 1 if max_packets > 0 else max_packets)
    except Exception as exc:
        return {"error": f"Failed to parse capture '{pcap_path.name}': {exc}", "packets": [], "dns": [], "http": [], "tls": [], "conversations": [], "endpoints": [], "protocols": {}, "suspicious": []}

    truncated = max_packets > 0 and len(pkts) > max_packets
    for idx, pkt in enumerate(pkts[:max_packets] if truncated else pkts, start=1):
        ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).isoformat()
        src_mac = pkt[Ether].src if pkt.haslayer(Ether) else ""
        dst_mac = pkt[Ether].dst if pkt.haslayer(Ether) else ""
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
        elif IPv6 is not None and pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst
        else:
            src_ip = ""
            dst_ip = ""
        sport = ""
        dport = ""
        proto = "Other"

        if pkt.haslayer(TCP):
            proto = "TCP"
            sport = str(pkt[TCP].sport)
            dport = str(pkt[TCP].dport)
            if pkt[TCP].dport in (80, 8080) or pkt[TCP].sport in (80, 8080):
                proto = "HTTP"
            elif pkt[TCP].dport == 443 or pkt[TCP].sport == 443:
                proto = "TLS/HTTPS"
            elif pkt[TCP].dport == 22 or pkt[TCP].sport == 22:
                proto = "SSH"
        elif pkt.haslayer(UDP):
            proto = "UDP"
            sport = str(pkt[UDP].sport)
            dport = str(pkt[UDP].dport)
            if pkt.haslayer(DNS):
                proto = "DNS"

        protocols[proto] += 1
        if src_ip:
            endpoints[src_ip] += 1
        if dst_ip:
            endpoints[dst_ip] += 1

        hit_port = None
        if dport.isdigit() and int(dport) in SUSPICIOUS_PORTS:
            hit_port = int(dport)
        elif sport.isdigit() and int(sport) in SUSPICIOUS_PORTS:
            hit_port = int(sport)
        if hit_port is not None:
            suspicious.append({
                "timestamp_utc": ts,
                "src": f"{src_ip}:{sport}",
                "dst": f"{dst_ip}:{dport}",
                "reason": f"Traffic on notable port {hit_port}",
            })

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
            qnum = int(pkt[DNSQR].qtype)
            qlabel = f"{_DNS_QTYPES[qnum]} ({qnum})" if qnum in _DNS_QTYPES else str(qnum)
            dns_queries.append({
                "timestamp_utc": ts,
                "src_ip": src_ip,
                "query": qname,
                "qtype": qlabel,
            })

        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            if payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ", b"CONNECT ", b"HTTP/")):
                first_line = payload.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
                host_m = re.search(rb"Host:\s*([^\r\n]+)", payload, re.I)
                host = host_m.group(1).decode("utf-8", errors="replace") if host_m else ""
                http_events.append({
                    "timestamp_utc": ts,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "host": host,
                    "request_line": first_line[:160],
                })
                if re.search(rb"^Authorization:\s*", payload, re.I | re.M):
                    suspicious.append({
                        "timestamp_utc": ts,
                        "src": f"{src_ip}:{sport}",
                        "dst": f"{dst_ip}:{dport}",
                        "reason": f"Plaintext HTTP Authorization header to {host or dst_ip} (secret redacted)",
                    })
            elif sni := _extract_tls_sni(payload):
                tls_events.append({
                    "timestamp_utc": ts,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "sni": sni,
                    "dport": dport,
                })

        if src_ip and dst_ip:
            conv_key = (proto, f"{src_ip}:{sport}", f"{dst_ip}:{dport}")
            if conv_key not in conversations:
                conversations[conv_key] = {
                    "protocol": proto,
                    "src": conv_key[1],
                    "dst": conv_key[2],
                    "packets": 0,
                    "bytes": 0,
                    "first_seen": ts,
                    "last_seen": ts,
                }
            conversations[conv_key]["packets"] += 1
            conversations[conv_key]["bytes"] += len(pkt)
            conversations[conv_key]["last_seen"] = ts

        packets_out.append({
            "no": idx,
            "timestamp_utc": ts,
            "src_ip": src_ip,
            "sport": sport,
            "dst_ip": dst_ip,
            "dport": dport,
            "proto": proto,
            "length": len(pkt),
            "src_mac": src_mac,
            "dst_mac": dst_mac,
        })

    return {
        "total_packets": len(packets_out),
        "truncated": truncated,
        "warnings": [f"Only the first {max_packets:,} packets were analyzed. The capture contains additional packets."] if truncated else [],
        "packets": packets_out,
        "dns": dns_queries,
        "http": http_events,
        "tls": tls_events,
        "conversations": sorted(conversations.values(), key=lambda c: c["packets"], reverse=True),
        "endpoints": [{"ip": ip, "packet_count": cnt} for ip, cnt in endpoints.most_common()],
        "protocols": dict(protocols),
        "suspicious": suspicious,
    }


def _decode_ipv4_hex(hp: str) -> str:
    ip_h, port_h = hp.split(":")
    ip_b = bytes.fromhex(ip_h)
    ip_s = ".".join(str(b) for b in reversed(ip_b))
    return f"{ip_s}:{int(port_h, 16)}"


def _decode_ipv6_hex(hp: str) -> str:
    ip_h, port_h = hp.split(":")
    if len(ip_h) == 32:
        raw = bytes.fromhex(ip_h)
        # Linux /proc/net/tcp6 stores 4x 32-bit little-endian words
        words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
        be = b"".join(words)
        groups = [f"{be[i]:02x}{be[i+1]:02x}" for i in range(0, 16, 2)]
        ip_s = ":".join(groups)
        if ip_s == "0000:0000:0000:0000:0000:0000:0000:0000":
            ip_s = "::"
        elif ip_s == "0000:0000:0000:0000:0000:0000:0000:0001":
            ip_s = "::1"
    else:
        ip_s = ip_h
    return f"[{ip_s}]:{int(port_h, 16)}"


def _map_socket_inodes_to_pids(root_dir: Path) -> dict[str, str]:
    """Map socket inode numbers to 'pid (comm)' by inspecting /proc/<pid>/fd (best-effort)."""
    inode_map: dict[str, str] = {}
    proc_dir = root_dir / "proc"
    if not proc_dir.is_dir():
        return inode_map
    try:
        for entry in proc_dir.iterdir():
            if not entry.name.isdigit():
                continue
            fd_dir = entry / "fd"
            if not fd_dir.is_dir():
                continue
            comm = ""
            try:
                for fd in fd_dir.iterdir():
                    try:
                        target = fd.readlink().as_posix() if hasattr(fd, "readlink") else ""
                    except Exception:
                        import os
                        try:
                            target = os.readlink(fd)
                        except Exception:
                            target = ""
                    if target.startswith("socket:[") and target.endswith("]"):
                        ino = target[8:-1]
                        if not comm:
                            comm_p = entry / "comm"
                            comm = comm_p.read_text(encoding="utf-8", errors="replace").strip() if comm_p.is_file() else "?"
                        inode_map[ino] = f"PID {entry.name} ({comm})"
            except PermissionError:
                continue
            except Exception:
                continue
    except Exception:
        pass
    return inode_map


def analyze_linux_network_deep(root_dir: Path) -> dict[str, Any]:
    """Deep inspection of Linux network config, interfaces, routes, ARP, live sockets+PIDs, UFW, DHCP, and DNS."""
    artifacts: list[dict[str, str]] = []
    conversations: list[dict[str, Any]] = []
    dns_entries: list[dict[str, Any]] = []
    suspicious: list[dict[str, Any]] = []
    endpoints: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    now_ts = datetime.now(timezone.utc).isoformat()

    # 1. Network Interfaces (/sys/class/net + /proc/net/dev + ip -br addr)
    ip_addrs: dict[str, str] = {}
    if root_dir == Path("/") and shutil.which("ip"):
        try:
            out = subprocess.check_output(["ip", "-br", "addr"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    ip_addrs[parts[0]] = f"{parts[1]} | {' '.join(parts[2:])}"
                elif len(parts) == 2:
                    ip_addrs[parts[0]] = parts[1]
        except Exception:
            pass

    net_dev_stats: dict[str, str] = {}
    proc_dev = root_dir / "proc" / "net" / "dev"
    if proc_dev.is_file():
        try:
            for line in proc_dev.read_text(encoding="utf-8", errors="replace").splitlines()[2:]:
                if ":" in line:
                    iface, rest = line.split(":", 1)
                    cols = rest.split()
                    if len(cols) >= 10:
                        net_dev_stats[iface.strip()] = f"RX={cols[0]}B ({cols[1]} pkts) | TX={cols[8]}B ({cols[9]} pkts)"
        except Exception:
            pass

    sys_net = root_dir / "sys" / "class" / "net"
    if sys_net.is_dir():
        try:
            for iface_dir in sorted(sys_net.iterdir()):
                name = iface_dir.name
                mac = (iface_dir / "address").read_text(encoding="utf-8", errors="replace").strip() if (iface_dir / "address").is_file() else ""
                state = (iface_dir / "operstate").read_text(encoding="utf-8", errors="replace").strip() if (iface_dir / "operstate").is_file() else ""
                mtu = (iface_dir / "mtu").read_text(encoding="utf-8", errors="replace").strip() if (iface_dir / "mtu").is_file() else ""
                flags_p = iface_dir / "flags"
                promisc = False
                if flags_p.is_file():
                    try:
                        promisc = bool(int(flags_p.read_text(encoding="utf-8").strip(), 16) & 0x100)
                    except Exception:
                        pass
                addr_info = ip_addrs.get(name, "")
                traffic = net_dev_stats.get(name, "")
                summary = f"State={state or 'unknown'} | MAC={mac} | MTU={mtu}"
                if addr_info:
                    summary += f" | Addr={addr_info}"
                if traffic:
                    summary += f" | {traffic}"
                if promisc:
                    summary += " | [PROMISCUOUS]"
                    suspicious.append({
                        "timestamp_utc": now_ts,
                        "src": name,
                        "dst": mac,
                        "reason": f"Interface {name} has PROMISCUOUS flag set (possible packet sniffing)",
                    })
                artifacts.append({"type": "Interface", "source": str(iface_dir), "timestamp": "Live", "summary": summary[:260]})
        except Exception:
            pass

    # 2. Routing Table (/proc/net/route)
    proc_route = root_dir / "proc" / "net" / "route"
    if proc_route.is_file():
        try:
            for line in proc_route.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 8:
                    def _hex_ip(h: str) -> str:
                        b = bytes.fromhex(h)
                        return ".".join(str(x) for x in reversed(b))
                    dst = _hex_ip(parts[1])
                    gw = _hex_ip(parts[2])
                    mask = _hex_ip(parts[7])
                    tag = "Default Gateway" if dst == "0.0.0.0" and gw != "0.0.0.0" else "Route"
                    artifacts.append({
                        "type": tag,
                        "source": str(proc_route),
                        "timestamp": "Live",
                        "summary": f"Iface={parts[0]} | Dest={dst}/{mask} | Gateway={gw}",
                    })
        except Exception:
            pass

    # 3. UFW Logs
    ufw = root_dir / "var" / "log" / "ufw.log"
    if ufw.is_file():
        for line in ufw.read_text(encoding="utf-8", errors="replace").splitlines()[:500]:
            if "[UFW " in line:
                artifacts.append({
                    "type": "UFW Firewall",
                    "source": str(ufw),
                    "timestamp": line[:15],
                    "summary": line[:220],
                })
                src_m = re.search(r"SRC=([^\s]+)", line)
                dst_m = re.search(r"DST=([^\s]+)", line)
                proto_m = re.search(r"PROTO=([^\s]+)", line)
                dpt_m = re.search(r"DPT=([^\s]+)", line)
                if src_m:
                    endpoints[src_m.group(1)] += 1
                if dst_m:
                    endpoints[dst_m.group(1)] += 1
                if proto_m:
                    protocols[f"UFW-{proto_m.group(1)}"] += 1
                if "[UFW BLOCK]" in line and src_m and dst_m:
                    dpt = dpt_m.group(1) if dpt_m else ""
                    suspicious.append({
                        "timestamp_utc": line[:15],
                        "src": src_m.group(1),
                        "dst": f"{dst_m.group(1)}:{dpt}" if dpt else dst_m.group(1),
                        "reason": f"UFW BLOCK ({proto_m.group(1) if proto_m else 'IP'})",
                    })

    # 4. DNS Config (/etc/resolv.conf) & /etc/hosts
    resolv = root_dir / "etc" / "resolv.conf"
    if resolv.is_file():
        for line in resolv.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                artifacts.append({"type": "DNS Config", "source": str(resolv), "timestamp": "", "summary": s})
                if s.lower().startswith("nameserver "):
                    ns_ip = s.split(None, 1)[1].strip()
                    endpoints[ns_ip] += 1
                    dns_entries.append({"timestamp_utc": "Config", "src_ip": "resolv.conf", "query": ns_ip, "qtype": "Nameserver"})

    hosts = root_dir / "etc" / "hosts"
    if hosts.is_file():
        for line in hosts.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                artifacts.append({"type": "Hosts Entry", "source": str(hosts), "timestamp": "", "summary": s[:220]})
                parts = s.split()
                if len(parts) >= 2:
                    endpoints[parts[0]] += 1
                    dns_entries.append({"timestamp_utc": "/etc/hosts", "src_ip": parts[0], "query": " ".join(parts[1:]), "qtype": "Static Host"})

    # 5. NetworkManager Profiles (redacting secrets)
    nm_dir = root_dir / "etc" / "NetworkManager" / "system-connections"
    if nm_dir.is_dir():
        try:
            for prof in nm_dir.iterdir():
                if prof.is_file():
                    try:
                        raw_txt = prof.read_text(encoding="utf-8", errors="replace")
                    except PermissionError:
                        artifacts.append({"type": "NetworkManager Profile", "source": str(prof), "timestamp": "", "summary": "Permission denied (run with elevated privileges to read Wi-Fi profile)"})
                        continue
                    lines = []
                    for l in raw_txt.splitlines():
                        if any(sec in l.lower() for sec in ("psk=", "password=", "secret=")):
                            lines.append(l.split("=", 1)[0] + "=[REDACTED]")
                        else:
                            lines.append(l)
                    artifacts.append({
                        "type": "NetworkManager Profile",
                        "source": str(prof),
                        "timestamp": "",
                        "summary": " | ".join(l for l in lines if l.strip())[:240],
                    })
        except PermissionError:
            artifacts.append({"type": "NetworkManager Profile", "source": str(nm_dir), "timestamp": "", "summary": "Permission denied reading system-connections"})

    # 6. DHCP Leases
    for lease_glob in ("var/lib/NetworkManager/*.lease", "var/lib/dhcp/*.leases", "var/lib/dhclient/*.leases"):
        for lf in root_dir.glob(lease_glob):
            if lf.is_file():
                try:
                    txt = lf.read_text(encoding="utf-8", errors="replace")[:400].replace("\n", " | ")
                    artifacts.append({"type": "DHCP Lease", "source": str(lf), "timestamp": "", "summary": txt[:240]})
                except Exception:
                    pass

    # 7. ARP Neighbor Cache
    proc_arp = root_dir / "proc" / "net" / "arp"
    if proc_arp.is_file():
        try:
            for line in proc_arp.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 6:
                    endpoints[parts[0]] += 1
                    protocols["ARP"] += 1
                    artifacts.append({
                        "type": "ARP Neighbor",
                        "source": str(proc_arp),
                        "timestamp": "Live",
                        "summary": f"IP={parts[0]} | MAC={parts[3]} | Flags={parts[2]} | Dev={parts[5]}",
                    })
        except Exception:
            pass

    # 8. Live IPv4 + IPv6 Sockets with PID/Process Correlation
    inode_pids = _map_socket_inodes_to_pids(root_dir)
    st_map = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "0A": "LISTEN"}
    sock_specs = (
        ("TCP", root_dir / "proc" / "net" / "tcp", _decode_ipv4_hex),
        ("TCP6", root_dir / "proc" / "net" / "tcp6", _decode_ipv6_hex),
        ("UDP", root_dir / "proc" / "net" / "udp", _decode_ipv4_hex),
        ("UDP6", root_dir / "proc" / "net" / "udp6", _decode_ipv6_hex),
    )
    for proto_name, proc_file, decoder in sock_specs:
        if not proc_file.is_file():
            continue
        try:
            for line in proc_file.read_text(encoding="utf-8", errors="replace").splitlines()[1:250]:
                parts = line.split()
                if len(parts) < 10:
                    continue
                local = decoder(parts[1])
                remote = decoder(parts[2])
                state = st_map.get(parts[3], f"0x{parts[3]}")
                uid = parts[7]
                inode = parts[9]
                proc_owner = inode_pids.get(inode, f"uid={uid}")
                protocols[proto_name] += 1

                l_ip = local.rsplit(":", 1)[0].strip("[]")
                r_ip = remote.rsplit(":", 1)[0].strip("[]")
                l_port = local.rsplit(":", 1)[1] if ":" in local else ""
                r_port = remote.rsplit(":", 1)[1] if ":" in remote else ""
                if l_ip and l_ip not in ("0.0.0.0", "::"):
                    endpoints[l_ip] += 1
                if r_ip and r_ip not in ("0.0.0.0", "::"):
                    endpoints[r_ip] += 1

                conversations.append({
                    "protocol": f"{proto_name} ({state})",
                    "src": f"{local} [{proc_owner}]",
                    "dst": remote,
                    "packets": 1,
                    "bytes": 0,
                    "first_seen": "Live",
                    "last_seen": proc_owner,
                })
                artifacts.append({
                    "type": f"{proto_name} Socket",
                    "source": str(proc_file),
                    "timestamp": "Live",
                    "summary": f"{state} | {local} -> {remote} | {proc_owner}",
                })

                for p_str in (l_port, r_port):
                    if p_str.isdigit() and int(p_str) in SUSPICIOUS_PORTS:
                        suspicious.append({
                            "timestamp_utc": "Live",
                            "src": f"{local} ({proc_owner})",
                            "dst": remote,
                            "reason": f"Live {proto_name} socket on notable port {p_str} ({state})",
                        })
                        break
        except Exception:
            pass

    return {
        "artifacts": artifacts,
        "conversations": conversations,
        "dns": dns_entries,
        "endpoints": [{"ip": ip, "packet_count": cnt} for ip, cnt in endpoints.most_common(150)],
        "protocols": dict(protocols),
        "suspicious": suspicious,
    }


def parse_linux_network_artifacts(root_dir: Path) -> list[dict[str, str]]:
    """Parse UFW logs, resolv.conf, NetworkManager profiles, DHCP leases, and live /proc/net sockets."""
    return analyze_linux_network_deep(root_dir)["artifacts"]
