"""
network_scanner.py - Network security scanner
Scans open ports using Python sockets, discovers local devices,
and flags commonly exploited ports with advisory notes.
"""

import socket
import struct
import concurrent.futures
import streamlit as st
from datetime import datetime
from utils.helpers import scan_port, get_local_ip, get_network_prefix, COMMON_PORTS
from utils.db import add_scan

# Vulnerability advisories for known risky open ports
PORT_ADVISORIES = {
    21:    ("HIGH",   "FTP is unencrypted. Use SFTP/FTPS instead."),
    23:    ("CRITICAL", "Telnet transmits data in plaintext. Disable immediately."),
    25:    ("MEDIUM",  "SMTP open to world may enable spam relay."),
    53:    ("MEDIUM",  "Open DNS may enable amplification attacks."),
    110:   ("MEDIUM",  "POP3 is unencrypted. Use POP3S (995)."),
    143:   ("MEDIUM",  "IMAP is unencrypted. Use IMAPS (993)."),
    445:   ("HIGH",   "SMB (port 445) is a common ransomware attack vector."),
    3389:  ("HIGH",   "RDP exposed to the internet is a critical risk."),
    6379:  ("CRITICAL", "Redis without auth exposed publicly is dangerous."),
    27017: ("CRITICAL", "MongoDB without auth exposed publicly is dangerous."),
}


def scan_ports(host: str, ports: list[int], timeout: float = 0.5) -> list[dict]:
    """Scan a list of ports on a host and return open port details."""
    results = []

    def check(port):
        if scan_port(host, port, timeout):
            service = COMMON_PORTS.get(port, "Unknown")
            advisory = PORT_ADVISORIES.get(port)
            return {
                "port": port,
                "service": service,
                "status": "OPEN",
                "risk": advisory[0] if advisory else "LOW",
                "advisory": advisory[1] if advisory else "No known advisory.",
            }
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(check, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                results.append(res)

    results.sort(key=lambda x: x["port"])
    return results


def discover_local_hosts(prefix: str, timeout: float = 0.3) -> list[dict]:
    """Scan /24 subnet for responding hosts (via TCP port 80/443/22)."""
    hosts = []
    check_ports = [22, 80, 443, 8080]

    def probe(i):
        ip = f"{prefix}{i}"
        for port in check_ports:
            if scan_port(ip, port, timeout):
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except Exception:
                    hostname = "Unknown"
                return {"ip": ip, "hostname": hostname, "status": "UP", "probe_port": port}
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        futures = [executor.submit(probe, i) for i in range(1, 255)]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                hosts.append(res)

    hosts.sort(key=lambda x: int(x["ip"].split(".")[-1]))
    return hosts


def render_network_scanner():
    """Render the network security module page."""
    st.markdown('<h2 class="module-title">🌐 Network Security Module</h2>', unsafe_allow_html=True)
    st.markdown("Scan ports, discover local network devices, and identify potential security vulnerabilities.")

    tab1, tab2 = st.tabs(["🔍 Port Scanner", "📡 Network Discovery"])

    with tab1:
        st.markdown("#### Port Scanner")
        local_ip = get_local_ip()

        target_host = st.text_input(
            "Target host (IP or hostname)",
            value=local_ip,
            help="Enter an IP address or hostname to scan."
        )

        scan_mode = st.selectbox(
            "Scan Mode",
            ["Common Ports (Top 20)", "Extended Scan (Top 50)", "Custom Range"],
        )

        if scan_mode == "Common Ports (Top 20)":
            ports_to_scan = list(COMMON_PORTS.keys())[:20]
        elif scan_mode == "Extended Scan (Top 50)":
            ports_to_scan = list(range(20, 1025, 20)) + list(COMMON_PORTS.keys())
            ports_to_scan = sorted(set(ports_to_scan))[:50]
        else:
            start_port = st.number_input("Start Port", min_value=1, max_value=65535, value=1)
            end_port = st.number_input("End Port", min_value=1, max_value=65535, value=1024)
            ports_to_scan = list(range(int(start_port), int(end_port) + 1))

        if st.button("🚀 Start Port Scan", use_container_width=True, type="primary"):
            if not target_host:
                st.error("Please enter a target host.")
            else:
                st.markdown(f"Scanning **{target_host}** — {len(ports_to_scan)} ports...")
                with st.spinner("Scanning ports..."):
                    start = datetime.now()
                    open_ports = scan_ports(target_host, ports_to_scan, timeout=0.5)
                    elapsed = (datetime.now() - start).total_seconds()

                st.success(f"✅ Scan complete in {elapsed:.1f}s — {len(open_ports)} open port(s) found.")

                if open_ports:
                    # Risk summary
                    high_risk = [p for p in open_ports if p["risk"] in ("HIGH", "CRITICAL")]
                    med_risk = [p for p in open_ports if p["risk"] == "MEDIUM"]

                    r1, r2, r3 = st.columns(3)
                    with r1:
                        st.metric("Open Ports", len(open_ports))
                    with r2:
                        st.metric("High/Critical Risk", len(high_risk))
                    with r3:
                        st.metric("Medium Risk", len(med_risk))

                    st.markdown("#### Open Ports")
                    for port_info in open_ports:
                        risk = port_info["risk"]
                        risk_colors = {"LOW": "#22c55e", "MEDIUM": "#f59e0b",
                                       "HIGH": "#ef4444", "CRITICAL": "#dc2626"}
                        color = risk_colors.get(risk, "#94a3b8")
                        st.markdown(f"""
                        <div style="background:#0d1117; border-left:4px solid {color};
                                    border-radius:8px; padding:0.8rem 1rem; margin:0.4rem 0;">
                            <div style="display:flex; justify-content:space-between; align-items:center;">
                                <div>
                                    <span style="font-weight:700; font-size:1.05rem;">Port {port_info['port']}</span>
                                    &nbsp;&nbsp;
                                    <span style="color:#94a3b8;">{port_info['service']}</span>
                                </div>
                                <div style="color:{color}; font-weight:600;">{risk}</div>
                            </div>
                            <div style="color:#94a3b8; font-size:0.85rem; margin-top:0.3rem;">
                                {port_info['advisory']}
                            </div>
                        </div>
                        """, unsafe_allow_html=True)
                else:
                    st.info("No open ports detected in the scanned range.")

                # Save history
                user = st.session_state.get("user")
                if user:
                    threat_score = min(100, len([p for p in open_ports if p["risk"] in ("HIGH", "CRITICAL")]) * 20)
                    add_scan(user["id"], "Port Scan", target_host,
                             f"{len(open_ports)} open ports", score_to_level(threat_score), threat_score)

    with tab2:
        st.markdown("#### Local Network Discovery")
        st.info("⚠️ Only scan networks you own or have permission to scan.")

        local_ip = get_local_ip()
        prefix = get_network_prefix(local_ip)
        st.markdown(f"**Your IP:** `{local_ip}` &nbsp;·&nbsp; **Network:** `{prefix}0/24`")

        if st.button("📡 Discover Devices", use_container_width=True, type="primary"):
            with st.spinner(f"Probing {prefix}0/24 — this may take 30-60 seconds..."):
                hosts = discover_local_hosts(prefix, timeout=0.3)

            if hosts:
                st.success(f"✅ Found {len(hosts)} responsive device(s)")
                st.markdown("#### Discovered Devices")
                for host in hosts:
                    st.markdown(f"""
                    <div style="background:#0d1117; border-left:4px solid #00d4ff;
                                border-radius:8px; padding:0.8rem 1rem; margin:0.4rem 0;">
                        <div style="display:flex; justify-content:space-between;">
                            <div>
                                <span style="font-weight:700;">🖥️ {host['ip']}</span>
                                &nbsp;&nbsp;
                                <span style="color:#94a3b8;">{host['hostname']}</span>
                            </div>
                            <div style="color:#22c55e;">UP · port {host['probe_port']}</div>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.info("No devices found (or firewall is blocking probes).")


def score_to_level(score: float) -> str:
    if score < 15: return "SAFE"
    if score < 35: return "LOW"
    if score < 60: return "MEDIUM"
    if score < 80: return "HIGH"
    return "CRITICAL"
