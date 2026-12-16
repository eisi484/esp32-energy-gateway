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
import http.client
import json
import socket
import statistics
import struct
import sys
import threading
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


def wait_device_up(base_url, timeout_s=60):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            st, data = http_req(base_url, "/api/status")
            if st == 200 and data.get("eth") and data.get("mb_up"):
                return data
        except Exception:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"Device at {base_url} (eth & mb_up) did not come up within {timeout_s}s")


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
    parser.add_argument("--modbus-minutes", type=float, default=30.0,
                        help="Duration of Modbus load test in minutes (default: 30)")
    parser.add_argument("--skip-config-write", action="store_true",
                        help="Skip POST /config reboot test")
    args = parser.parse_args()

    base_url = f"http://{args.host}"

    print("1. Checking /api/status ...")
    _, st = http_req(base_url, "/api/status")
    assert st.get("fw_version") == "2.0.2", f"Unexpected fw_version: {st.get('fw_version')}"
    assert st.get("sockets_max") == 32, f"Expected sockets_max=32, got {st.get('sockets_max')}"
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
        assert abs(em["power"] - gen1["emeters"][idx]["power"]) <= 15.0, \
            f"Power mismatch on emeter {idx}: {em['power']} vs {gen1['emeters'][idx]['power']}"
        emeters.append(em)

    phase_sum = sum(e["power"] for e in emeters)
    diff = abs(phase_sum - gen1["total_power"])
    assert diff <= 15.0, f"Phase sum {phase_sum:.2f} != total_power {gen1['total_power']:.2f}"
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
        wait_device_up(base_url, timeout_s=60)
        _, cfg_after = http_req(base_url, "/api/config", password=args.password)
        for key in ("h_ip", "h_port", "h_sid", "h_sid2", "h_writes", "mb_ips",
                    "hi_en", "s_ip", "pa", "pb", "pc", "m_fb", "mq_en", "sh_mode",
                    "mq_usr", "dhcp", "sip", "sgw", "snm"):
            assert cfg_before.get(key) == cfg_after.get(key), \
                f"Field {key} changed after single-field POST: {cfg_before.get(key)} -> {cfg_after.get(key)}"
        print("   OK: All other config fields preserved across single-field save + reboot")

    print("5. Testing sub-range cache hit (37100/38 -> 37100/7) ...")
    s_sub1 = socket.create_connection((args.host, 502), timeout=10)
    s_sub2 = socket.create_connection((args.host, 502), timeout=10)
    try:
        sub_ok = False
        for attempt in range(2):
            # Read 37100/38 until mb_misses stops increasing (ensures fresh 37100/38 block)
            raw_38 = None
            for _ in range(3):
                _, st_pre = http_req(base_url, "/api/status")
                misses_before = st_pre["mb_misses"]
                raw_38 = modbus_read_holding(s_sub1, 1, 1, 37100, 38)
                _, st_mid = http_req(base_url, "/api/status")
                if st_mid["mb_misses"] == misses_before:
                    break

            hits_before_sub = st_mid["mb_hits"]
            raw_7 = modbus_read_holding(s_sub2, 2, 1, 37100, 7)
            _, st_after_sub = http_req(base_url, "/api/status")

            if st_after_sub["mb_hits"] > hits_before_sub:
                assert raw_7 == raw_38[:14], "Sub-range 37100/7 bytes do not match 37100/38 prefix!"
                print(f"   OK: 37100/7 matched 37100/38[:14] and hit cache "
                      f"(hits {hits_before_sub} -> {st_after_sub['mb_hits']}, attempt {attempt + 1})")
                sub_ok = True
                break
        assert sub_ok, "Expected cache hit for 37100/7 inside 37100/38 (missed on both attempts)"
    finally:
        s_sub1.close()
        s_sub2.close()

    print(f"6. Running {args.modbus_minutes:.1f}-minute threaded load test "
          f"(4 HTTP Keep-Alive @1s + 2 Modbus + new HTTP @5s) ...")
    _, st_start = http_req(base_url, "/api/status")
    rst_before = st_start["reset_count"]
    uptime_before = st_start["uptime"]

    stop_event = threading.Event()
    lock = threading.Lock()
    errors = []

    ka_paths = ["/status", "/emeter/0", "/emeter/1", "/emeter/2"]
    ka_total_reconn = [0, 0, 0, 0]
    ka_unexp_reconn = [0, 0, 0, 0]
    ka_cycles = 0

    mb_cycles = 0
    mb_cycle_times = []

    new_http_ok = 0
    new_http_fail = 0
    max_sockets_used = st_start.get("sockets_used", 0)
    min_heap = st_start.get("min_free_heap", st_start.get("heap", 0))

    def ka_worker():
        nonlocal ka_cycles
        conns = [http.client.HTTPConnection(args.host, 80, timeout=10) for _ in ka_paths]
        last_req_t = [0.0, 0.0, 0.0, 0.0]
        try:
            while not stop_event.is_set():
                t0 = time.time()
                for idx, path in enumerate(ka_paths):
                    if stop_event.is_set():
                        break
                    now_r = time.time()
                    dt_since = (now_r - last_req_t[idx]) if last_req_t[idx] > 0 else 999.0
                    try:
                        conns[idx].request("GET", path, headers={"Connection": "keep-alive"})
                        resp = conns[idx].getresponse()
                        resp.read()
                        assert resp.status == 200, f"Keep-Alive {path} returned {resp.status}"
                        last_req_t[idx] = time.time()
                    except Exception:
                        with lock:
                            ka_total_reconn[idx] += 1
                            if dt_since < 4.0:
                                ka_unexp_reconn[idx] += 1
                        try:
                            conns[idx].close()
                        except Exception:
                            pass
                        try:
                            conns[idx] = http.client.HTTPConnection(args.host, 80, timeout=10)
                            conns[idx].request("GET", path, headers={"Connection": "keep-alive"})
                            resp = conns[idx].getresponse()
                            resp.read()
                            assert resp.status == 200, f"Keep-Alive reconnect {path} returned {resp.status}"
                            last_req_t[idx] = time.time()
                        except Exception as exc:
                            with lock:
                                errors.append(f"Keep-Alive {path} failed: {exc}")
                            stop_event.set()
                            return
                with lock:
                    ka_cycles += 1
                elapsed = time.time() - t0
                if elapsed < 1.0:
                    stop_event.wait(1.0 - elapsed)
        finally:
            for c in conns:
                try:
                    c.close()
                except Exception:
                    pass

    def mb_worker():
        nonlocal mb_cycles
        s_c1 = socket.create_connection((args.host, 502), timeout=15)
        s_c2 = socket.create_connection((args.host, 502), timeout=15)
        c1_regs = [(37100, 38), (32064, 2), (32080, 2)]
        c2_regs = [(37100, 7), (37113, 2), (32066, 50)]
        tid = 1
        try:
            while not stop_event.is_set():
                t0 = time.time()
                try:
                    for start, cnt in c1_regs:
                        modbus_read_holding(s_c1, tid, 1, start, cnt)
                        tid = (tid % 65000) + 1
                    for start, cnt in c2_regs:
                        modbus_read_holding(s_c2, tid, 1, start, cnt)
                        tid = (tid % 65000) + 1
                except Exception as exc:
                    with lock:
                        errors.append(f"Modbus error at cycle {mb_cycles}: {exc}")
                    stop_event.set()
                    return
                dt = time.time() - t0
                with lock:
                    mb_cycles += 1
                    mb_cycle_times.append(dt)
                stop_event.wait(1.0)
        finally:
            s_c1.close()
            s_c2.close()

    def new_http_worker():
        nonlocal new_http_ok, new_http_fail, max_sockets_used, min_heap
        while not stop_event.is_set():
            try:
                c_new = http.client.HTTPConnection(args.host, 80, timeout=10)
                c_new.request("GET", "/api/status", headers={"Connection": "close"})
                r_new = c_new.getresponse()
                body_new = json.loads(r_new.read().decode("utf-8"))
                c_new.close()
                assert r_new.status == 200 and body_new.get("eth"), "New HTTP connection invalid status!"
                with lock:
                    new_http_ok += 1
                    max_sockets_used = max(max_sockets_used, body_new.get("sockets_used", 0))
                    cur_min = body_new.get("min_free_heap", body_new.get("heap", min_heap))
                    if cur_min > 0:
                        min_heap = min(min_heap, cur_min)
            except Exception as exc:
                with lock:
                    new_http_fail += 1
                    errors.append(f"New HTTP connection failed: {exc}")
                stop_event.set()
                return
            stop_event.wait(5.0)

    threads = [
        threading.Thread(target=ka_worker, daemon=True),
        threading.Thread(target=mb_worker, daemon=True),
        threading.Thread(target=new_http_worker, daemon=True),
    ]
    for t in threads:
        t.start()

    end_t = time.time() + args.modbus_minutes * 60.0
    while time.time() < end_t and not stop_event.is_set():
        time.sleep(1.0)
    stop_event.set()
    for t in threads:
        t.join(timeout=15.0)

    if errors:
        raise RuntimeError("; ".join(errors))

    _, st_end = http_req(base_url, "/api/status")
    max_sockets_used = max(max_sockets_used, st_end.get("sockets_used", 0))
    cur_min_heap = st_end.get("min_free_heap", st_end.get("heap", min_heap))
    if cur_min_heap > 0:
        min_heap = min(min_heap, cur_min_heap)

    assert st_end["reset_count"] == rst_before, \
        f"Device rebooted during load test! reset_count {rst_before} -> {st_end['reset_count']}"
    assert st_end["uptime"] >= uptime_before, "Uptime went backwards"
    assert st_end["mb_hits"] > st_start["mb_hits"], "Expected mb_hits to increase"

    for idx, unexp in enumerate(ka_unexp_reconn):
        assert unexp == 0, \
            f"Keep-Alive conn {ka_paths[idx]} had {unexp} unexpected reconnects (<4s since last req)"

    mb_med = statistics.median(mb_cycle_times) if mb_cycle_times else 0.0
    mb_max = max(mb_cycle_times) if mb_cycle_times else 0.0

    print(f"   OK: ka_cycles={ka_cycles}, mb_cycles={mb_cycles} (median={mb_med:.2f}s, max={mb_max:.2f}s), "
          f"new_http(ok={new_http_ok}, fail={new_http_fail}), "
          f"ka_reconnects(total={ka_total_reconn}, unexpected_<4s={ka_unexp_reconn}), "
          f"sockets_max_used={max_sockets_used}/{st_end.get('sockets_max')}, "
          f"heap_min={min_heap}, reset_count={rst_before}->{st_end['reset_count']}, "
          f"http_rejected={st_end.get('http_rejected')}, http_purged={st_end.get('http_purged')}, "
          f"mb_rejected={st_end.get('mb_rejected')}")
    print(f"   Client stats: {st_end.get('mb_clients_stats')}")
    print(f"   Top regs:     {st_end.get('mb_top_regs')}")
    print("\nALL TESTS PASSED.")


if __name__ == "__main__":
    main()
