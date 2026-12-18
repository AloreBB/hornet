import getpass
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

REPO = Path(__file__).resolve().parents[1]
BOG = timezone(timedelta(hours=-5))
ANALYSIS = "Causa probable: prueba"


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        self.server.requests.append((self.path, body))
        status, payload = 200, {"ok": True}
        if "/sendMessage" in self.path:
            status = self.server.telegram_status
        elif self.path.endswith("/v1/messages"):
            status = self.server.ai_status
            payload = {"content": [{"type": "text", "text": ANALYSIS}]} if status == 200 else {"error": {"message": "boom"}}
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_HEAD = _handle


class MonitorTestBase(unittest.TestCase):
    def setUp(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        self.srv.requests, self.srv.telegram_status, self.srv.ai_status = [], 200, 200
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.app = self.tmp / "app"
        self.app.mkdir()
        shutil.copy(REPO / "monitor.sh", self.app / "monitor.sh")
        shutil.copytree(REPO / "ai", self.app / "ai", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        (self.app / "VERSION").write_text("test\n")
        xdg = self.tmp / "xdg" / "hornet"
        xdg.mkdir(parents=True)
        (xdg / "credentials").write_text("TELEGRAM_BOT_TOKEN=123:abc\nNTFY_TOKEN=\nAI_API_KEY=k-test\n")
        (self.tmp / "home").mkdir()
        self.auth_log = self.tmp / "auth.log"
        self.write_config()

    def write_config(self, ai=True, explain_alerts=True, healthcheck=True):
        config = {
            "notifications": {"telegram_chat_id": "1", "url": "", "topic": "", "icon": ""},
            "baseline": {"users": ["nobody-such:/bin/false"], "ssh_keys": [], "crontabs": []},
            "whitelist": {"ports": [], "processes": [], "containers": [], "extensions": []},
            "healthcheck_url": f"{self.url}/hc/abc" if healthcheck else "",
        }
        if ai:
            config["ai"] = {"base_url": f"{self.url}/ai", "model": "MiniMax-M3", "explain_alerts": explain_alerts}
        (self.app / "config.json").write_text(json.dumps(config))

    def run_monitor(self, *args, checks=None, extra_env=None):
        env = {k: v for k, v in os.environ.items() if k not in ("TELEGRAM_BOT_TOKEN", "NTFY_TOKEN", "AI_API_KEY")}
        env.update({
            "HOME": str(self.tmp / "home"),
            "XDG_CONFIG_HOME": str(self.tmp / "xdg"),
            "TELEGRAM_API_BASE": self.url,
            "HORNET_STATE_FILE": str(self.tmp / "state"),
            "HORNET_AUTH_LOG": str(self.auth_log),
            "HORNET_JOURNALCTL": str(REPO / "ai" / "tests" / "fake_journalctl.py"),
            "HORNET_FAKE_JOURNAL": str(self.tmp / "journal.jsonl"),
            "HORNET_AUTHORIZED_KEYS": str(self.tmp / "authorized_keys"),
        })
        if checks is not None:
            env["HORNET_CHECKS"] = checks
        env.update(extra_env or {})
        return subprocess.run(["bash", str(self.app / "monitor.sh"), *args], env=env,
                              capture_output=True, text=True, timeout=120)

    def telegram_texts(self):
        return [parse_qs(body)["text"][0] for path, body in self.srv.requests if "/sendMessage" in path]

    def paths(self):
        return [path for path, _ in self.srv.requests]


class DeliveryTest(MonitorTestBase):
    def test_test_mode_sends_one_message(self):
        res = self.run_monitor("--test")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(self.telegram_texts()), 1)

    def test_test_mode_prints_analysis_when_ai_configured(self):
        res = self.run_monitor("--test")
        self.assertIn(ANALYSIS, res.stdout)

    def test_alert_includes_analysis_and_is_recorded(self):
        res = self.run_monitor(checks="check_users_and_keys")
        self.assertEqual(res.returncode, 0, res.stderr)
        texts = self.telegram_texts()
        self.assertEqual(len(texts), 1)
        self.assertIn("🧠 Análisis (IA): " + ANALYSIS, texts[0])
        records = [json.loads(line) for line in (self.app / "alerts.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["analysis"], ANALYSIS)
        self.assertEqual(records[0]["level"], "alert")
        self.assertIn("/hc/abc", self.paths())
        self.assertIn("Hornet scan complete", res.stdout)

    def test_alert_sent_without_analysis_when_ai_fails(self):
        self.srv.ai_status = 500
        res = self.run_monitor(checks="check_users_and_keys")
        texts = self.telegram_texts()
        self.assertEqual(len(texts), 1)
        self.assertNotIn("Análisis", texts[0])
        self.assertIn("ERROR explain", res.stderr)

    def test_failed_delivery_pings_fail_and_keeps_state(self):
        self.srv.telegram_status = 500
        self.run_monitor(checks="check_users_and_keys")
        self.assertIn("/hc/abc/fail", self.paths())
        self.assertFalse((self.tmp / "state").exists())
        self.assertFalse((self.app / "alerts.jsonl").exists())

    def test_without_ai_section_no_analysis_requested(self):
        self.write_config(ai=False)
        self.run_monitor(checks="check_users_and_keys")
        self.assertEqual(len(self.telegram_texts()), 1)
        self.assertFalse(any(p.endswith("/v1/messages") for p in self.paths()))

    def test_unchanged_state_sends_nothing_but_pings(self):
        self.run_monitor(checks="check_users_and_keys")
        self.srv.requests.clear()
        self.run_monitor(checks="check_users_and_keys")
        self.assertEqual(self.telegram_texts(), [])
        self.assertIn("/hc/abc", self.paths())


class SshTest(MonitorTestBase):
    USER = getpass.getuser()

    def auth_line(self, method, user, ip, port, when=None, pid=1):
        ts = (when or datetime.now(BOG)).isoformat(timespec="microseconds")
        suffix = " ssh2: ED25519 SHA256:unknownfp" if method == "publickey" else " ssh2"
        return f"{ts} vmi sshd[{pid}]: Accepted {method} for {user} from {ip} port {port}{suffix}\n"

    def ssh_login(self, ip="191.95.52.193", port="5000", conn_id=None):
        """Run the rc hook for a channel; by default on a fresh fake connection."""
        if conn_id is None:
            _, conn_id = self.fake_connection()
        return self.run_monitor("--ssh-login", extra_env={"SSH_CONNECTION": f"{ip} {port} 10.0.0.1 22",
                                                          "HORNET_SSH_CONN_ID": conn_id})

    def journal(self, method, user, ip, port, uid=0, comm="sshd"):
        """Journal entry as logged by the connection's root sshd monitor. The fake
        connection is a child of this test process, so the monitor pid is os.getpid()."""
        msg = f"Accepted {method} for {user} from {ip} port {port} ssh2"
        if method == "publickey":
            msg += ": ED25519 SHA256:unknownfp"
        entry = {"_PID": str(os.getpid()), "_UID": str(uid), "_COMM": comm, "MESSAGE": msg}
        with open(self.tmp / "journal.jsonl", "a") as f:
            f.write(json.dumps(entry) + "\n")

    def fake_connection(self):
        """A live process standing in for a connection's sshd; returns its "pid starttime" id."""
        proc = subprocess.Popen(["sleep", "60"])
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        stat = Path(f"/proc/{proc.pid}/stat").read_text()
        return proc, f"{proc.pid} {stat.rsplit(') ', 1)[1].split()[19]}"

    def test_new_ip_is_warning_then_deduplicated(self):
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        res = self.ssh_login()
        self.assertEqual(res.returncode, 0, res.stderr)
        texts = self.telegram_texts()
        self.assertEqual(len(texts), 1)
        self.assertIn("⚠️", texts[0])
        self.assertIn("191.95.52.193", texts[0])
        self.assertIn("IP nueva", texts[0])
        self.ssh_login()
        self.assertEqual(len(self.telegram_texts()), 1)

    def test_known_ip_with_key_is_info(self):
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        (self.app / "ssh-known-ips").write_text("191.95.52.193\n")
        self.ssh_login()
        text = self.telegram_texts()[0]
        self.assertIn("🔑", text)
        self.assertIn("IP conocida", text)

    def test_password_login_is_warning(self):
        self.journal("password", self.USER, "191.95.52.193", 5000)
        (self.app / "ssh-known-ips").write_text("191.95.52.193\n")
        self.ssh_login()
        text = self.telegram_texts()[0]
        self.assertIn("⚠️", text)
        self.assertIn("contraseña", text)

    def expire_dedup_window(self, ip="191.95.52.193"):
        (self.app / "ssh-last-notified").write_text(f"{ip} 1000\n")

    def test_new_channel_on_same_connection_is_silent_after_window(self):
        # Clients like Argos keep one SSH connection open and open new channels on it
        # (tmux attach, sftp upload, list-sessions); sshd runs ~/.ssh/rc for each one.
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        _, conn = self.fake_connection()
        self.ssh_login(conn_id=conn)
        self.expire_dedup_window()
        self.ssh_login(conn_id=conn)
        self.assertEqual(len(self.telegram_texts()), 1)

    def test_new_connection_from_same_ip_alerts_after_window(self):
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        self.journal("publickey", self.USER, "191.95.52.193", 5001)
        _, first = self.fake_connection()
        _, second = self.fake_connection()
        self.ssh_login(port="5000", conn_id=first)
        self.expire_dedup_window()
        self.ssh_login(port="5001", conn_id=second)
        self.assertEqual(len(self.telegram_texts()), 2)

    def test_alternating_ips_keep_their_own_window(self):
        # Two clients reconnecting in turns (phone + another device) used to reset each
        # other's 10-minute window, so every reconnection alerted again.
        for port in (5000, 5001):
            self.journal("publickey", self.USER, "191.95.52.193", port)
        self.journal("publickey", self.USER, "127.0.0.1", 6000)
        self.ssh_login(ip="191.95.52.193", port="5000")
        self.ssh_login(ip="127.0.0.1", port="6000")
        self.ssh_login(ip="191.95.52.193", port="5001")
        self.assertEqual(len(self.telegram_texts()), 2)
        ips = [line.split()[0] for line in (self.app / "ssh-last-notified").read_text().splitlines()]
        self.assertCountEqual(ips, ["191.95.52.193", "127.0.0.1"])

    def test_expired_ip_windows_are_pruned(self):
        (self.app / "ssh-last-notified").write_text("45.1.2.3 1000\n")
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        self.ssh_login()
        lines = (self.app / "ssh-last-notified").read_text().splitlines()
        self.assertEqual([line.split()[0] for line in lines], ["191.95.52.193"])

    def test_closed_connection_is_forgotten(self):
        # Same ip:port and even a recycled PID must alert again once the old connection closed.
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        proc, conn = self.fake_connection()
        self.ssh_login(conn_id=conn)
        proc.kill()
        proc.wait()
        self.expire_dedup_window()
        _, new_conn = self.fake_connection()
        self.ssh_login(conn_id=new_conn)
        self.assertEqual(len(self.telegram_texts()), 2)
        self.assertNotIn(conn, (self.app / "ssh-notified-conns").read_text().splitlines())

    def test_failed_delivery_does_not_silence_the_connection(self):
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        _, conn = self.fake_connection()
        self.srv.telegram_status = 500
        self.ssh_login(conn_id=conn)
        self.srv.telegram_status = 200
        self.ssh_login(conn_id=conn)
        self.assertEqual(len(self.telegram_texts()), 2)  # failed attempt + retry on next channel

    def test_forged_entries_are_ignored(self):
        # What logger(1) produces: same text, but the user's uid/comm in the trusted fields.
        (self.app / "ssh-known-ips").write_text("191.95.52.193\n")
        self.journal("publickey", self.USER, "191.95.52.193", 5000, uid=1001, comm="logger")
        self.auth_log.write_text(self.auth_line("publickey", self.USER, "191.95.52.193", 5000))
        self.ssh_login()
        text = self.telegram_texts()[0]
        self.assertIn("método desconocido", text)
        self.assertIn("⚠️", text)

    def test_duplicate_entries_are_flagged(self):
        (self.app / "ssh-known-ips").write_text("191.95.52.193\n")
        self.journal("password", self.USER, "191.95.52.193", 5000)
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        self.ssh_login()
        text = self.telegram_texts()[0]
        self.assertIn("falsificado", text)
        self.assertIn("⚠️", text)

    def test_unverifiable_connection_is_warning(self):
        # No connection id from ssh-rc: the method can't be checked against the journal.
        (self.app / "ssh-known-ips").write_text("191.95.52.193\n")
        self.journal("publickey", self.USER, "191.95.52.193", 5000)
        self.ssh_login(conn_id="")
        text = self.telegram_texts()[0]
        self.assertIn("método desconocido", text)
        self.assertIn("⚠️", text)

    def test_ssh_rc_skips_dedup_without_root_sshd_monitor(self):
        # sshd chain where no ancestor sshd has a root-owned sshd parent (e.g. a user-run
        # sshd daemon): rc must not invent a connection id that could merge connections.
        fake_bin = self.tmp / "fakebin"
        fake_bin.mkdir()
        shutil.copy("/bin/sh", fake_bin / "sshd")
        home = self.tmp / "rc-home"
        (home / ".hornet").mkdir(parents=True)
        out = self.tmp / "rc-out"
        monitor = home / ".hornet" / "monitor.sh"
        monitor.write_text(f'#!/bin/sh\necho "$HORNET_SSH_CONN_ID" > "{out}"\n')
        monitor.chmod(0o755)
        script = f'"{fake_bin}/sshd" -c \'sh "{REPO}/ssh-rc"; :\'; :'
        subprocess.run([str(fake_bin / "sshd"), "-c", script], env={"HOME": str(home), "PATH": os.environ["PATH"]},
                       timeout=10, check=True)
        for _ in range(50):
            if out.exists():
                break
            time.sleep(0.1)
        self.assertEqual(out.read_text().strip(), "")

    def test_ssh_login_without_ssh_connection_is_silent(self):
        res = self.run_monitor("--ssh-login", extra_env={"SSH_CONNECTION": ""})
        self.assertEqual(res.returncode, 0)
        self.assertEqual(self.telegram_texts(), [])

    def test_check_reports_other_users_once_and_never_recovers(self):
        self.run_monitor(checks="check_ssh_logins")  # first run only creates the cursor
        self.assertTrue((self.app / "ssh-scan.cursor").exists())
        self.assertEqual(self.telegram_texts(), [])
        (self.app / "ssh-scan.cursor").write_text("2026-01-01T00:00:00-05:00\n")
        self.auth_log.write_text(self.auth_line("password", "intruso", "45.1.2.3", 6000)
                                 + self.auth_line("publickey", self.USER, "191.95.52.193", 5000))
        self.run_monitor(checks="check_ssh_logins")
        texts = self.telegram_texts()
        self.assertEqual(len(texts), 1)
        self.assertIn("Intruso en la puerta", texts[0])
        self.assertIn("intruso", texts[0])
        self.assertIn("45.1.2.3", texts[0])
        self.assertNotIn("191.95.52.193", texts[0])
        self.run_monitor(checks="check_ssh_logins")
        self.assertEqual(len(self.telegram_texts()), 1)

    def test_ssh_rc_is_silent_without_install(self):
        empty_home = self.tmp / "empty-home"
        empty_home.mkdir()
        res = subprocess.run(["sh", str(REPO / "ssh-rc")], env={"HOME": str(empty_home), "PATH": os.environ["PATH"]},
                             capture_output=True, text=True, timeout=5)
        self.assertEqual(res.returncode, 0)
        self.assertEqual((res.stdout, res.stderr), ("", ""))


class OutboundTest(MonitorTestBase):
    def fake_ss(self, lines):
        fakebin = self.tmp / "fakebin"
        fakebin.mkdir(exist_ok=True)
        output = self.tmp / "ss-output"
        output.write_text("\n".join(lines) + "\n")
        ss = fakebin / "ss"
        ss.write_text(f'#!/bin/sh\ncat "{output}"\n')
        ss.chmod(0o755)
        return {"PATH": f"{fakebin}:{os.environ['PATH']}"}

    def test_loopback_and_private_mining_ports_are_not_alerts(self):
        # adb -> Android emulator is 127.0.0.1:5555; a LAN peer is not a pool either.
        env = self.fake_ss([
            'ESTAB 0 0 127.0.0.1:48857 127.0.0.1:5555 users:(("adb",pid=1,fd=4))',
            'ESTAB 0 0 127.0.0.1:5555 127.0.0.1:48857 users:(("qemu-system-x86",pid=2,fd=9))',
            'ESTAB 0 0 [::1]:40000 [::1]:5555 users:(("adb",pid=1,fd=5))',
            'ESTAB 0 0 192.168.1.20:50000 192.168.1.10:3333 users:(("miner",pid=3,fd=6))',
        ])
        res = self.run_monitor(checks="check_outbound", extra_env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.telegram_texts(), [])

    def test_public_mining_pool_is_alerted_with_peer_address(self):
        env = self.fake_ss([
            'ESTAB 0 0 127.0.0.1:48857 127.0.0.1:5555 users:(("adb",pid=1,fd=4))',
            'ESTAB 0 0 89.117.54.91:50000 203.0.113.10:3333 users:(("xmrig",pid=2,fd=5))',
        ])
        res = self.run_monitor(checks="check_outbound", extra_env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        texts = self.telegram_texts()
        self.assertEqual(len(texts), 1)
        self.assertIn("203.0.113.10:3333", texts[0])
        self.assertNotIn("127.0.0.1:5555", texts[0])


class SshKeysBaselineTest(MonitorTestBase):
    def setUp(self):
        super().setUp()
        self.keys_file = self.tmp / "authorized_keys_under_test"
        self.key_dir = self.tmp / "keys"
        self.key_dir.mkdir()

    def new_key(self, comment):
        """Generate a real ed25519 key; return (authorized_keys line, SHA256 fingerprint)."""
        path = self.key_dir / comment
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)
        pub = Path(f"{path}.pub")
        fp = subprocess.run(["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True, check=True).stdout.split()[1]
        return pub.read_text().strip(), fp

    def set_ssh_baseline(self, *entries):
        config = json.loads((self.app / "config.json").read_text())
        config["baseline"]["ssh_keys"] = list(entries)
        (self.app / "config.json").write_text(json.dumps(config))

    def write_keys(self, *lines):
        self.keys_file.write_text("".join(f"{line}\n" for line in lines))

    def trust(self, fp):
        return f"{self.keys_file}:{fp}"

    def key_alerts(self):
        return [t for t in self.telegram_texts() if str(self.keys_file) in t]

    def scan(self):
        res = self.run_monitor(checks="check_users_and_keys")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("syntax error", res.stderr)
        return res

    def test_trusted_keys_do_not_alert(self):
        key_a, fp_a = self.new_key("key-a")
        key_b, fp_b = self.new_key("key-b")
        self.set_ssh_baseline(self.trust(fp_a), self.trust(fp_b))
        self.write_keys(key_a, key_b)
        self.scan()
        self.assertEqual(self.key_alerts(), [])

    def test_untrusted_key_alerts_with_its_comment_and_fingerprint(self):
        key_a, fp_a = self.new_key("key-a")
        key_b, fp_b = self.new_key("intruder-b")
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys(key_a, key_b)
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("intruder-b", alerts[0])
        self.assertIn(fp_b, alerts[0])
        self.assertNotIn(fp_a, alerts[0])

    def test_swapped_key_with_same_count_alerts(self):
        key_a, fp_a = self.new_key("key-a")
        _, fp_b = self.new_key("key-b")
        key_c, fp_c = self.new_key("intruder-c")
        self.set_ssh_baseline(self.trust(fp_a), self.trust(fp_b))
        self.write_keys(key_a, key_c)
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn(fp_c, alerts[0])

    def test_each_new_untrusted_key_alerts_again(self):
        key_a, fp_a = self.new_key("key-a")
        key_b, _ = self.new_key("intruder-b")
        key_c, fp_c = self.new_key("intruder-c")
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys(key_a, key_b)
        self.scan()
        self.scan()
        self.assertEqual(len(self.key_alerts()), 1)
        self.write_keys(key_a, key_b, key_c)
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 2)
        self.assertIn(fp_c, alerts[1])

    def test_key_with_options_is_checked(self):
        key_a, fp_a = self.new_key("key-a")
        key_b, fp_b = self.new_key("intruder-b")
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys(key_a, f'from="203.0.113.5",no-pty {key_b}')
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn(fp_b, alerts[0])

    def test_empty_keys_file_does_not_alert(self):
        _, fp_a = self.new_key("key-a")
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys()
        res = self.scan()
        self.assertEqual(self.key_alerts(), [])
        self.assertNotIn("not a public key file", res.stderr)

    def suggested_entry(self, alert):
        match = re.search(r'añade "([^"]+)"', alert)
        self.assertIsNotNone(match, alert)
        return match.group(1)

    def test_private_key_marker_in_first_line_does_not_hide_later_keys(self):
        # `ssh-keygen -lf FILE` treats a file whose first line mentions "PRIVATE KEY"
        # as a private key and fingerprints only that first key.
        key_a, fp_a = self.new_key("PRIVATE KEY")
        key_b, fp_b = self.new_key("intruder-b")
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys(key_a, key_b)
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn(fp_b, alerts[0])

    def test_line_sshd_accepts_but_keygen_cannot_read_alerts(self):
        # sshd skips any run of spaces after the options; ssh-keygen does not.
        key_a, fp_a = self.new_key("key-a")
        key_b, _ = self.new_key("intruder-b")
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys(key_a, f"no-pty  {key_b}")
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("NO RECONOCIDA", alerts[0])
        self.assertIn("línea 2", alerts[0])

    @unittest.skipIf(os.geteuid() == 0, "root can read a chmod 000 file")
    def test_unreadable_keys_file_alerts(self):
        key_a, fp_a = self.new_key("key-a")
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys(key_a)
        self.keys_file.chmod(0)
        self.addCleanup(self.keys_file.chmod, 0o600)
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("no se puede leer", alerts[0])

    def test_many_untrusted_keys_are_summarised_in_one_alert(self):
        key_a, fp_a = self.new_key("key-a")
        intruders = [self.new_key(f"intruder-{i}") for i in range(8)]
        self.set_ssh_baseline(self.trust(fp_a))
        self.write_keys(key_a, *(line for line, _ in intruders))
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        listed = [fp for _, fp in intruders if fp in alerts[0]]
        self.assertEqual(len(listed), 5)
        self.assertIn("y 3 keys no autorizadas más", alerts[0])

    def options_trusted_scan(self, line):
        """Trust `line` with the entry Hornet itself suggests for it."""
        _, fp_other = self.new_key("other")
        self.set_ssh_baseline(self.trust(fp_other))
        self.write_keys(line)
        self.scan()
        entry = self.suggested_entry(self.key_alerts()[-1])
        self.set_ssh_baseline(entry)
        self.srv.requests.clear()
        self.scan()

    def test_key_trusted_with_its_options_does_not_alert(self):
        key_a, _ = self.new_key("key-a")
        self.options_trusted_scan(f'from="203.0.113.5",no-pty {key_a}')
        self.assertEqual(self.key_alerts(), [])

    def test_removing_options_from_a_trusted_key_alerts(self):
        key_a, fp_a = self.new_key("key-a")
        self.options_trusted_scan(f'from="203.0.113.5",no-pty {key_a}')
        self.write_keys(key_a)
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn(fp_a, alerts[0])

    def test_legacy_count_baseline_alerts_again_when_count_grows(self):
        key_a, _ = self.new_key("key-a")
        key_b, _ = self.new_key("key-b")
        key_c, _ = self.new_key("key-c")
        self.set_ssh_baseline(f"{self.keys_file}:1")
        self.write_keys(key_a, key_b)
        self.scan()
        self.scan()
        self.assertEqual(len(self.key_alerts()), 1)
        self.write_keys(key_a, key_b, key_c)
        self.scan()
        alerts = self.key_alerts()
        self.assertEqual(len(alerts), 2)
        self.assertIn("ahora tiene 3", alerts[1])


if __name__ == "__main__":
    unittest.main()
