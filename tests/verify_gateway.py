#!/usr/bin/env python3
"""
Verification script for esp32-energy-gateway v2.0.0 (stdlib only).

Tests:
  1. /api/status: fw_version, hichi_enabled=false, meter source Shelly/MQTT,
     stack_min_free, last_reset_reason, reset_count.
  2. /status and /emeter/0..2: phase sum == total_power, total/total_returned present.
  3. GET /api/config (Basic Auth): all fields present, passwords masked, hi_en == 0.
  4. POST /config with a single field: verifies partial update does not reset other
     fields (dhcp, static IP, phase_map, write policy, mqtt_user, etc.).
  5. 10-minute Modbus TCP load test (2 persistent connections, unit 1, registers
     32064, 32080, 37113, 37765) without device reboot.
"""

import argparse
import base64
import json
import socket
import struct
import sys
import time
import urllib.error
import urllib.request


def http_req(base_url, path, method="GET", password="", body=None, headers=None):
    url = f"{base_url.rstrip('/')}{path}"
    hdrs = dict(headers or {})
    if password:
        token = base64.b64encode(f"admin:{password}".encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def wait_device_up(base_url, timeout_s=30):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            st, data = http_req(base_url, "/api/status")
            if st == 200 and data.get("eth"):
                return data
        except Exception:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"Device at {base_url} did not come back up within {timeout_s}s")


def modbus_read_holding(sock, tid, unit, start, count):
    req = struct.pack(">HHHBBHH", tid, 0, 6, unit, 3, start, count)
    sock.sendall(req)
    hdr = b""
    while len(hdr) < 6:
        chunk = sock.recv(6 - len(hdr))
        if not chunk:
            raise ConnectionError("Modbus connection closed reading MBAP header")
        hdr += chunk
    r_tid, r_pid, r_len = struct.unpack(">HHH", hdr)
    pdu = b""
    while len(pdu) < r_len:
        chunk = sock.recv(r_len - len(pdu))
        if not chunk:
            raise ConnectionError("Modbus connection closed reading PDU")
        pdu += chunk
    if len(pdu) < 2 or (pdu[1] & 0x80):
        exc = pdu[2] if len(pdu) >= 3 else -1
        raise RuntimeError(f"Modbus exception on reg {start}: 0x{exc:02X}")
    byte_cnt = pdu[2]
    if byte_cnt != count * 2 or len(pdu) < 3 + byte_cnt:
        raise RuntimeError(f"Unexpected Modbus response length: {len(pdu)}")
    return pdu[3 : 3 + byte_cnt]


def main():
    parser = argparse.ArgumentParser(description="Verify esp32-energy-gateway v2.0.0")
    parser.add_argument("--host", default="192.168.2.103", help="Gateway IP/hostname")
    parser.add_argument("--password", default="", help="Admin Basic Auth password")
    parser.add_argument("--modbus-minutes", type=float, default=10.0,
                        help="Duration of Modbus load test in minutes (default: 10)")
    parser.add_argument("--skip-config-write", action="store_true",
                        help="Skip POST /config reboot test")
    args = parser.parse_args()

    base_url = f"http://{args.host}"

    print("1. Checking /api/status ...")
    _, st = http_req(base_url, "/api/status")
    assert st.get("fw_version") == "2.0.0", f"Unexpected fw_version: {st.get('fw_version')}"
    assert st.get("hi_en") is False, f"Expected hi_en=false, got {st.get('hi_en')}"
    assert st.get("src") in ("mqtt", "shelly", "huawei"), f"Unexpected meter src: {st.get('src')}"
    assert "last_reset_reason" in st and "reset_count" in st, "Missing reset diagnostics"
    assert isinstance(st.get("stack_min_free"), dict) and len(st["stack_min_free"]) > 0, \
        "Missing stack_min_free"
    print(f"   OK: fw={st['fw_version']}, src={st['src']}, reset={st['last_reset_reason']} (#{st['reset_count']}), "
          f"stacks={st['stack_min_free']}")

    print("2. Checking /status and /emeter/0..2 ...")
    _, gen1 = http_req(base_url, "/status")
    emeters = []
    for idx in range(3):
        _, em = http_req(base_url, f"/emeter/{idx}")
        assert em.get("is_valid") is True, f"/emeter/{idx} not valid: {em}"
        for k in ("power", "pf", "current", "voltage", "total", "total_returned"):
            assert k in em, f"/emeter/{idx} missing {k}"
            assert k in gen1["emeters"][idx], f"/status emeters[{idx}] missing {k}"
        assert abs(em["power"] - gen1["emeters"][idx]["power"]) < 0.05, \
            f"Power mismatch on emeter {idx}"
        emeters.append(em)

    phase_sum = sum(e["power"] for e in emeters)
    diff = abs(phase_sum - gen1["total_power"])
    assert diff < 0.1, f"Phase sum {phase_sum:.2f} != total_power {gen1['total_power']:.2f}"
    print(f"   OK: phase_sum={phase_sum:.2f} W == total_power={gen1['total_power']:.2f} W")

    print("3. Checking GET /api/config (Basic Auth) ...")
    _, cfg_before = http_req(base_url, "/api/config", password=args.password)
    assert cfg_before.get("hi_en") == 0, f"Expected hi_en=0, got {cfg_before.get('hi_en')}"
    assert cfg_before.get("adm_pw") in ("***", ""), "adm_pw not masked"
    assert cfg_before.get("mq_pwd") in ("***", ""), "mq_pwd not masked"
    print(f"   OK: dhcp={cfg_before['dhcp']}, sip={cfg_before['sip']}, h_ip={cfg_before['h_ip']}, "
          f"hi_en={cfg_before['hi_en']}")

    if not args.skip_config_write:
        print("4. Testing partial POST /config (single field h_cache) ...")
        orig_cache = cfg_before["h_cache"]
        _, post_res = http_req(
            base_url, "/config", method="POST", password=args.password,
            body={"h_cache": orig_cache},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert post_res.get("status") == "ok", f"POST /config failed: {post_res}"
        time.sleep(3.0)
        wait_device_up(base_url, timeout_s=30)
        _, cfg_after = http_req(base_url, "/api/config", password=args.password)
        for key in ("h_ip", "h_port", "h_sid", "h_sid2", "h_writes", "mb_ips",
                    "hi_en", "s_ip", "pa", "pb", "pc", "m_fb", "mq_en", "sh_mode",
                    "mq_usr", "dhcp", "sip", "sgw", "snm"):
            assert cfg_before.get(key) == cfg_after.get(key), \
                f"Field {key} changed after single-field POST: {cfg_before.get(key)} -> {cfg_after.get(key)}"
        print("   OK: All other config fields preserved across single-field save + reboot")

    print(f"5. Running {args.modbus_minutes:.1f}-minute Modbus TCP load test (2 persistent clients) ...")
    _, st_start = http_req(base_url, "/api/status")
    rst_before = st_start["reset_count"]
    uptime_before = st_start["uptime"]

    s_evcc = socket.create_connection((args.host, 502), timeout=10)
    s_iob  = socket.create_connection((args.host, 502), timeout=10)
    regs = [(32064, 2), (32080, 2), (37113, 2), (37765, 2)]
    tid = 1
    end_t = time.time() + args.modbus_minutes * 60.0
    cycles = 0
    try:
        while time.time() < end_t:
            # Client 1 (evcc-like): reads block 32064..32081 (18 regs) + individual regs
            modbus_read_holding(s_evcc, tid, 1, 32064, 18)
            tid = (tid % 65000) + 1
            for start, cnt in regs:
                modbus_read_holding(s_evcc, tid, 1, start, cnt)
                tid = (tid % 65000) + 1
            # Client 2 (ioBroker-like): reads same individual regs on 2nd connection
            for start, cnt in regs:
                modbus_read_holding(s_iob, tid, 1, start, cnt)
                tid = (tid % 65000) + 1
            cycles += 1
            time.sleep(2.0)
    finally:
        s_evcc.close()
        s_iob.close()

    _, st_end = http_req(base_url, "/api/status")
    assert st_end["reset_count"] == rst_before, \
        f"Device rebooted during load test! reset_count {rst_before} -> {st_end['reset_count']}"
    assert st_end["uptime"] >= uptime_before, "Uptime went backwards"
    assert st_end["mb_hits"] > st_start["mb_hits"], "Expected mb_hits to increase"
    print(f"   OK: {cycles} cycles completed without reboot. "
          f"hits={st_end['mb_hits']} (+{st_end['mb_hits'] - st_start['mb_hits']}), "
          f"misses={st_end['mb_misses']} (+{st_end['mb_misses'] - st_start['mb_misses']})")
    print(f"   Client stats: {st_end.get('mb_clients_stats')}")
    print(f"   Top regs:     {st_end.get('mb_top_regs')}")
    print("\nALL TESTS PASSED.")


if __name__ == "__main__":
    main()
