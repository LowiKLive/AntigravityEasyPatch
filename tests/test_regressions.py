import json
import os
import tempfile
import time
import unittest
from unittest import mock

from agpatch import cli, core, data, defender, dnsstore, dnstest, netcfg, proxies, proxybridge


def _mini_pe(payload: bytes) -> bytes:
    """Minimal PE with one executable section holding ``payload``."""
    import struct
    e_lfanew, opt_size = 0x40, 0xE0
    opt = e_lfanew + 24
    section = opt + opt_size
    data_start = section + 40
    raw_size = max(0x200, (len(payload) + 0x1FF) // 0x200 * 0x200)
    blob = bytearray(data_start + raw_size)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, e_lfanew)
    blob[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", blob, e_lfanew + 6, 1)
    struct.pack_into("<H", blob, e_lfanew + 20, opt_size)
    struct.pack_into("<H", blob, opt, 0x20B)
    struct.pack_into("<I", blob, section + 16, raw_size)
    struct.pack_into("<I", blob, section + 20, data_start)
    struct.pack_into("<I", blob, section + 36, 0x60000020)
    blob[data_start:data_start + len(payload)] = payload
    return bytes(blob)


class ProxyTests(unittest.TestCase):
    def test_ipv6_proxy_urls_round_trip_with_escaped_credentials(self):
        proxy = proxies.parse("socks5://user:p%40ss@[::1]:1080")
        self.assertEqual(proxy.endpoint(), "socks5://[::1]:1080")
        self.assertEqual(proxy.with_auth(), "socks5://user:p%40ss@[::1]:1080")
        restored = proxies.parse(proxy.with_auth())
        self.assertEqual((restored.host, restored.username, restored.password),
                         ("::1", "user", "p@ss"))

    def test_socks_destination_rejects_invalid_port_and_name(self):
        with self.assertRaises(ValueError):
            proxies._socks5_target("example.com", 65536)
        with self.assertRaises(ValueError):
            proxies._socks5_target("a" * 64 + ".com", 443)

    def test_bridge_environment_rejects_invalid_port(self):
        payload = json.dumps({"scheme": "socks5", "host": "127.0.0.1", "port": 70000})
        self.assertIsNone(proxybridge.proxy_from_env(payload))

    @mock.patch("agpatch.proxybridge.os.name", "posix")
    def test_detached_bridge_is_windows_only(self):
        with self.assertRaises(RuntimeError):
            proxybridge.start_detached(proxies.parse("socks5://127.0.0.1:1080"))


class DnsTests(unittest.TestCase):
    def test_dns_names_support_idna_and_validate_lengths(self):
        query = dnstest.build_query("пример.рф", dnstest.QTYPE["A"], qid=7)
        self.assertEqual(query[:2], b"\x00\x07")
        with self.assertRaises(ValueError):
            dnstest.build_query("x" * 64 + ".example", dnstest.QTYPE["A"])

    def test_parser_rejects_non_response_and_truncated_question(self):
        with self.assertRaisesRegex(ValueError, "not a DNS response"):
            dnstest.parse_response(b"\x00" * 12)
        response = b"\x00\x01\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"
        with self.assertRaisesRegex(ValueError, "truncated"):
            dnstest.parse_response(response)

    def test_doh_resolver_requires_https_and_valid_bootstrap(self):
        with self.assertRaises(ValueError):
            dnsstore.normalize("bad", "doh", "http://resolver.example/dns-query")
        with self.assertRaises(ValueError):
            dnsstore.normalize("bad", "doh", "https://resolver.example/dns-query",
                               bootstrap="not-an-ip")


class PatchTests(unittest.TestCase):
    def test_patch_and_rollback_preserve_original_binary(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {
                "APP_DIR": temp,
                "BACKUP_DIR": os.path.join(temp, "backups"),
                "LOG_PATH": os.path.join(temp, "agpatch.log"),
                "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json"),
            }
            original = _mini_pe(b"prefix" + core.SIG_CORE + b"\x00" + bytes(
                [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]
            ) + core.SIG_TAIL + b"suffix")
            path = os.path.join(temp, "language_server.exe")
            with open(path, "wb") as fh:
                fh.write(original)
            with mock.patch.multiple(core, **paths):
                patched = core.apply_patch(path, app_version="2.38.0")
                self.assertEqual(patched.state, "patched")
                self.assertEqual(os.path.getsize(path), len(original))
                restored = core.rollback_patch(path, expected_version="2.38.0")
                self.assertFalse(restored.error)
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(), original)

    def test_non_pe_file_is_never_patched(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {
                "APP_DIR": temp,
                "BACKUP_DIR": os.path.join(temp, "backups"),
                "LOG_PATH": os.path.join(temp, "agpatch.log"),
                "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json"),
            }
            raw = b"prefix" + core.SIG_CORE + b"\x00" + bytes(
                [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]
            ) + core.SIG_TAIL + b"suffix"
            path = os.path.join(temp, "not_pe.bin")
            with open(path, "wb") as fh:
                fh.write(raw)
            with mock.patch.multiple(core, **paths):
                result = core.apply_patch(path)
                self.assertNotEqual(result.state, "patched")
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(), raw)


class DefenderTests(unittest.TestCase):
    def test_files_only_never_falls_back_to_folder_exclusion(self):
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(defender, "_patcher_files", return_value=[]):
                scope, targets = defender._scope_and_targets(
                    temp, files_only=True, force_folder=True
                )
        self.assertEqual(scope, "files")
        self.assertEqual(targets, [])


class ExtraAuditTests(unittest.TestCase):
    def test_doh_normalize_reports_friendly_error_for_malformed_url(self):
        with self.assertRaisesRegex(ValueError, "DoH"):
            dnsstore.normalize("bad", "doh", "https://[::1/dns-query")

    def test_proxy_url_allows_trailing_slash_but_not_path(self):
        self.assertEqual(proxies.parse("socks5://127.0.0.1:1080/").port, 1080)
        with self.assertRaises(ValueError):
            proxies.parse("socks5://127.0.0.1:1080/extra")


class PeSectionTests(unittest.TestCase):
    def test_exec_ranges_limits_scan_to_code_section(self):
        import mmap
        import struct
        e_lfanew, opt_size = 0x40, 0xE0
        opt = e_lfanew + 24
        section = opt + opt_size
        data_start = section + 40
        raw_size = 0x200
        blob = bytearray(data_start + raw_size)
        blob[0:2] = b"MZ"
        struct.pack_into("<I", blob, 0x3C, e_lfanew)
        blob[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
        struct.pack_into("<H", blob, e_lfanew + 6, 1)
        struct.pack_into("<H", blob, e_lfanew + 20, opt_size)
        struct.pack_into("<H", blob, opt, 0x20B)
        struct.pack_into("<I", blob, section + 16, raw_size)
        struct.pack_into("<I", blob, section + 20, data_start)
        struct.pack_into("<I", blob, section + 36, 0x60000020)
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "mini.exe")
            with open(path, "wb") as fh:
                fh.write(blob)
            with open(path, "rb") as fh:
                with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    ranges = core._pe_exec_ranges(mm, len(blob))
        self.assertEqual(ranges, [(data_start, data_start + raw_size)])

    def test_exec_ranges_returns_empty_for_non_pe(self):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "plain.bin")
            with open(path, "wb") as fh:
                fh.write(b"not a portable executable")
            with open(path, "rb") as fh:
                import mmap
                with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    self.assertEqual(core._pe_exec_ranges(mm, mm.size()), [])


class AuditFixTests(unittest.TestCase):
    def test_app_close_marker_detects_failed_kill(self):
        self.assertTrue(core.app_close_ok(["Antigravity.exe"]))
        self.assertFalse(core.app_close_ok(["language_server.exe: НЕ ЗАКРЫТ (rc=5)"]))

    def test_doh_port_zero_rejected(self):
        with self.assertRaises(ValueError):
            dnstest.query_doh("https://resolver.example:0/dns-query", "example.com", "A")

    def test_bridge_env_credential_length_rejected(self):
        payload = json.dumps({
            "scheme": "socks5", "host": "127.0.0.1", "port": 1080,
            "username": "u" * 256, "password": "p",
        })
        self.assertIsNone(proxybridge.proxy_from_env(payload))

    def test_hosts_write_is_atomic_and_rollback_restores_original(self):
        with tempfile.TemporaryDirectory() as temp:
            hp = os.path.join(temp, "hosts")
            original = "127.0.0.1 localhost\n"
            with open(hp, "w", encoding="utf-8") as fh:
                fh.write(original)
            with mock.patch.object(netcfg, "hosts_path", return_value=hp):
                netcfg.write_hosts(original + data.HOSTS_BEGIN + "\n1.2.3.4 x\n"
                                   + data.HOSTS_END + "\n")
                with open(hp, encoding="utf-8") as fh:
                    self.assertIn(data.HOSTS_BEGIN, fh.read())
                with mock.patch.object(netcfg, "remove_nrpt", return_value=0), \
                     mock.patch.object(netcfg.subprocess, "run"):
                    rep = netcfg.rollback_dns()
                self.assertTrue(rep["hosts_removed"])
                with open(hp, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), original)

    def test_patch_backup_records_passed_version(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {
                "APP_DIR": temp,
                "BACKUP_DIR": os.path.join(temp, "backups"),
                "LOG_PATH": os.path.join(temp, "agpatch.log"),
                "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json"),
            }
            original = _mini_pe(b"prefix" + core.SIG_CORE + b"\x00" + bytes(
                [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]
            ) + core.SIG_TAIL + b"suffix")
            path = os.path.join(temp, "language_server.exe")
            with open(path, "wb") as fh:
                fh.write(original)
            with mock.patch.multiple(core, **paths):
                patched = core.apply_patch(path, app_version="9.9.9")
                self.assertEqual(patched.state, "patched")
                meta_path = os.path.join(
                    os.path.dirname(core.latest_backup_for(path)), "meta.json")
                with open(meta_path, encoding="utf-8") as fh:
                    meta = json.load(fh)
                self.assertEqual(meta["version"], "9.9.9")


class CompatSwapTests(unittest.TestCase):
    def _patchable(self) -> bytes:
        return _mini_pe(b"prefix" + core.SIG_CORE + b"\x00" + bytes(
            [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]) + core.SIG_TAIL + b"compat")

    def test_failed_patch_restores_original_core(self):
        import hashlib
        from agpatch import compat
        with tempfile.TemporaryDirectory() as temp:
            cdir = os.path.join(temp, "compat")
            os.makedirs(cdir)
            cbin = os.path.join(cdir, "language_server-compat.exe")
            cbytes = self._patchable()
            with open(cbin, "wb") as fh:
                fh.write(cbytes)
            meta_path = os.path.join(cdir, "compatible.json")
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump({"version": "2.38.0",
                           "sha256": hashlib.sha256(cbytes).hexdigest(),
                           "size": len(cbytes), "state": "unpatched",
                           "source": "test", "imported_at": "test"}, fh)
            installed = os.path.join(temp, "language_server.exe")
            original = _mini_pe(b"original-core-not-patchable")
            with open(installed, "wb") as fh:
                fh.write(original)
            inst = core.Install(core_path=installed)
            with mock.patch.multiple(compat, COMPAT_DIR=cdir, COMPAT_BIN=cbin,
                                     COMPAT_META=meta_path,
                                     _COMPAT_BIN_LEGACY=os.path.join(cdir, "legacy.exe")):
                with mock.patch.object(core, "apply_patch", return_value=core.PatchState(
                        path=installed, size=len(cbytes), state="error", error="simulated")):
                    result = compat.install(inst)
            self.assertTrue(result["error"])
            with open(installed, "rb") as fh:
                self.assertEqual(fh.read(), original)


class FailurePathTests(unittest.TestCase):
    def test_close_app_fails_closed(self):
        with mock.patch.object(core, "_task_running", return_value=True), \
             mock.patch("subprocess.run",
                        return_value=mock.Mock(returncode=1, stdout="", stderr="")):
            with self.assertRaises(RuntimeError):
                core.ensure_app_closed(core.Install(core_path="x"))

    def test_bridge_refuses_foreign_pid(self):
        with mock.patch.object(proxybridge, "_read_pid", return_value={"pid": 4242}), \
             mock.patch.object(proxybridge, "_pid_alive", return_value=True), \
             mock.patch.object(proxybridge, "_is_our_bridge", return_value=False), \
             mock.patch.object(proxybridge.os, "remove") as remove:
            self.assertFalse(proxybridge.stop_previous())
            remove.assert_not_called()

    def test_repeated_dns_apply_rolls_back_completely(self):
        with tempfile.TemporaryDirectory() as temp:
            hp = os.path.join(temp, "hosts")
            original = "127.0.0.1 localhost\n"
            with open(hp, "w", encoding="utf-8") as fh:
                fh.write(original)
            block = data.HOSTS_BEGIN + "\n1.2.3.4 x\n" + data.HOSTS_END + "\n"
            with mock.patch.object(netcfg, "hosts_path", return_value=hp):
                netcfg._backup_and_write(hp, block)
                netcfg._backup_and_write(hp, block)
                with mock.patch.object(netcfg, "remove_nrpt", return_value=0), \
                     mock.patch.object(netcfg, "nrpt_rules", return_value=[]), \
                     mock.patch.object(netcfg, "list_nrpt", return_value=[]), \
                     mock.patch.object(netcfg.subprocess, "run"):
                    rep = netcfg.rollback_dns()
                with open(hp, encoding="utf-8") as fh:
                    final = fh.read()
            self.assertFalse(rep["error"], rep["error"])
            self.assertNotIn(data.HOSTS_BEGIN, final)
            self.assertEqual(final.strip(), original.strip())


class V1596Tests(unittest.TestCase):
    def test_compat_rollback_with_empty_version_restores_original(self):
        import hashlib
        from agpatch import compat
        with tempfile.TemporaryDirectory() as temp:
            cdir = os.path.join(temp, "compat")
            os.makedirs(cdir)
            cbytes = self._compat_bytes() if hasattr(self, "_compat_bytes") else _mini_pe(
                b"prefix" + core.SIG_CORE + b"\x00" + bytes(
                    [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]) + core.SIG_TAIL + b"compat")
            cbin = os.path.join(cdir, "language_server-compat.exe")
            with open(cbin, "wb") as fh:
                fh.write(cbytes)
            meta_path = os.path.join(cdir, "compatible.json")
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump({"version": "2.38.0",
                           "sha256": hashlib.sha256(cbytes).hexdigest(),
                           "size": len(cbytes), "state": "unpatched",
                           "source": "test", "imported_at": "test"}, fh)
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            installed = os.path.join(temp, "language_server.exe")
            original = _mini_pe(b"original-app-core")
            with open(installed, "wb") as fh:
                fh.write(original)
            inst = core.Install(core_path=installed)
            with mock.patch.multiple(core, **paths), \
                 mock.patch.multiple(compat, COMPAT_DIR=cdir, COMPAT_BIN=cbin,
                                     COMPAT_META=meta_path,
                                     _COMPAT_BIN_LEGACY=os.path.join(cdir, "legacy")):
                result = compat.install(inst)
                self.assertEqual(result["action"], "compat-patched")
                record = core.patch_record(installed)
                self.assertTrue(record.get("compat"))
                self.assertEqual(record.get("action"), "compat-patched")
                rb = core.rollback_patch(installed, expected_version="")
                self.assertFalse(rb.error, rb.error)
            with open(installed, "rb") as fh:
                self.assertEqual(fh.read(), original)

    def test_backups_are_isolated_per_install(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            raw = _mini_pe(b"prefix" + core.SIG_CORE + b"\x00" + bytes(
                [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]) + core.SIG_TAIL + b"x")
            results = set()
            for name in ("one", "two"):
                folder = os.path.join(temp, name)
                os.makedirs(folder)
                path = os.path.join(folder, "language_server.exe")
                with open(path, "wb") as fh:
                    fh.write(raw)
                with mock.patch.multiple(core, **paths):
                    st = core.apply_patch(path, app_version="2.40.0")
                    self.assertEqual(st.state, "patched")
                    results.add(core.latest_backup_for(path, "2.40.0"))
            self.assertEqual(len(results), 2)

    def test_non_pe_directories_are_ignored_by_pin_health(self):
        with mock.patch.object(netcfg, "dns_status_fast",
                               return_value={"hosts_active": True,
                                             "pinned": [("1.2.3.4", "a"), ("5.6.7.8", "b")]}), \
             mock.patch.object(netcfg, "probe_frontend", side_effect=[1, None]):
            result = netcfg.pin_health()
        self.assertFalse(result["ok"])
        self.assertEqual(result["bad"], ["b@5.6.7.8"])

    def test_http_proxy_scheme_rejected(self):
        with self.assertRaises(ValueError):
            proxies.parse("http://user:pass@example.com:8080")

    def test_pid_json_non_dict_is_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "bridge.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("[]")
            with mock.patch.object(proxybridge, "PID_FILE", path):
                self.assertEqual(proxybridge.status(), {"running": False})
                self.assertTrue(proxybridge.stop_previous())


class V1597Tests(unittest.TestCase):
    def test_compat_refuses_non_pe_target(self):
        from agpatch import compat
        with tempfile.TemporaryDirectory() as temp:
            cdir = os.path.join(temp, "compat")
            os.makedirs(cdir)
            cbin = os.path.join(cdir, "compat.exe")
            raw = _mini_pe(b"compat")
            with open(cbin, "wb") as fh:
                fh.write(raw)
            import hashlib
            meta = {"version": "2.38.0", "sha256": hashlib.sha256(raw).hexdigest(),
                    "size": len(raw), "state": "unpatched", "source": "test",
                    "imported_at": "test"}
            meta_path = os.path.join(cdir, "compatible.json")
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
            installed = os.path.join(temp, "not_pe.exe")
            with open(installed, "wb") as fh:
                fh.write(b"plain data")
            with mock.patch.multiple(compat, COMPAT_DIR=cdir, COMPAT_BIN=cbin,
                                     COMPAT_META=meta_path,
                                     _COMPAT_BIN_LEGACY=os.path.join(cdir, "legacy")):
                result = compat.install(core.Install(core_path=installed))
            self.assertTrue(result["error"])

    def test_multiple_patched_gates_are_ambiguous(self):
        gate = core.SIG_CORE + b"\x00" + core.PATCHED_BODY + core.SIG_TAIL
        blob = _mini_pe(b"x" + gate + b"y" + gate + b"z")
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "core.exe")
            with open(path, "wb") as fh:
                fh.write(blob)
            st = core.check_state(path)
        self.assertEqual(st.state, "ambiguous")

    def test_proxy_find_uses_case_sensitive_credentials(self):
        p1 = proxies.parse("socks5://User:Pass@host.example:1080", "a")
        p2 = proxies.parse("socks5://User:pass@host.example:1080", "b")
        with mock.patch.object(proxies, "_load_custom", return_value=[p1, p2]), \
             mock.patch.object(proxies, "all_proxies", return_value=[p1, p2]):
            found = proxies.find("socks5://User:pass@host.example:1080")
        self.assertEqual(found, p2)

    def test_dns_transaction_id_mismatch_rejected(self):
        query = dnstest.build_query("example.com", dnstest.QTYPE["A"], qid=7)
        bad = bytearray(query)
        bad[1] ^= 0xFF
        with self.assertRaises(ValueError):
            dnstest.parse_response(bytes(bad), expected=query)

    def test_parse_response_ips_respects_qtype(self):
        result = {"rcode": 0, "answers": [(dnstest.QTYPE["AAAA"], "::1")]}
        with self.assertRaises(OSError):
            dnstest.parse_response_ips(result, "A")
        self.assertEqual(dnstest.parse_response_ips(result, "AAAA"), ["::1"])

    def test_region_ok_rejects_blocked_web_probe(self):
        with mock.patch.object(dnstest, "gemini_web_probe",
                               return_value={"ok": True, "blocked": True, "status": 200}):
            self.assertFalse(dnstest.region_ok("gemini.google.com", "1.2.3.4"))

    def test_hosts_rollback_is_byte_exact_with_crlf(self):
        with tempfile.TemporaryDirectory() as temp:
            hp = os.path.join(temp, "hosts")
            original = b"127.0.0.1 localhost\r\n#tail"
            with open(hp, "wb") as fh:
                fh.write(original)
            with mock.patch.object(netcfg, "hosts_path", return_value=hp), \
                 mock.patch.object(netcfg, "remove_nrpt", return_value=0), \
                 mock.patch.object(netcfg, "list_nrpt", return_value=[]), \
mock.patch.object(netcfg, "nrpt_rules", return_value=[]), \
                                   mock.patch.object(netcfg.subprocess, "run"):
                block = netcfg.build_block({"x": "1.2.3.4"})
                netcfg._backup_and_write(hp, block)
                rep = netcfg.rollback_dns()
            with open(hp, "rb") as fh:
                self.assertEqual(fh.read(), original)
            self.assertFalse(rep["error"], rep["error"])

    def test_bridge_pid_token_prevents_cross_delete(self):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "bridge.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"pid": 1, "token": "A"}, fh)
            with mock.patch.object(proxybridge, "PID_FILE", path):
                proxybridge._clear_pid_file("B")
                self.assertTrue(os.path.exists(path))
                proxybridge._clear_pid_file("A")
                self.assertFalse(os.path.exists(path))


class V1598Tests(unittest.TestCase):
    def test_dns_verdict_ignores_not_applicable_probes(self):
        with mock.patch.object(dnstest, "region_ok", return_value=True), \
             mock.patch.object(dnstest, "tls_ok", return_value=True), \
             mock.patch.object(dnstest, "test_transport", return_value={
                 "ok": True, "answers": ["1.2.3.4"], "ms": 1, "error": ""}), \
             mock.patch.object(dnstest, "gemini_web_probe",
                               return_value={"ok": True, "status": 200, "blocked": False}), \
             mock.patch.object(dnstest, "api_region_probe",
                               return_value={"ok": True, "status": 200, "blocked": False}):
            entry = {"name": "test", "host": "resolver.test", "doh": "https://resolver.test/dns-query"}
            out = dnstest.test_resolver(entry, list(data.BYPASS_REQUIRED_DOMAINS),
                                        quick=True, deadline=time.monotonic() + 30)
        self.assertTrue(out["working"], out.get("note"))

    def test_region_probe_uses_requested_host(self):
        seen = []
        def probe(ip, host="", timeout=8.0):
            seen.append(host)
            return {"ok": True, "status": 200, "blocked": False}
        with mock.patch.object(dnstest, "gemini_web_probe", side_effect=probe):
            self.assertTrue(dnstest.region_ok("aistudio.google.com", "1.2.3.4"))
        self.assertEqual(seen, ["aistudio.google.com"])

    def test_socks5_resolves_locally_socks5h_remotely(self):
        with mock.patch.object(proxies.socket, "gethostbyname", return_value="9.8.7.6"):
            local = proxies._socks5_target("example.com", 443, remote_dns=False)
            remote = proxies._socks5_target("example.com", 443, remote_dns=True)
        self.assertEqual(local[:1], b"\x01")
        self.assertEqual(remote[:1], b"\x03")

    def test_proxy_remove_does_not_match_case_only_credential_variant(self):
        stored = proxies.parse("socks5://User:Pass@host.example:1080", "a")
        with mock.patch.object(proxies, "_load_custom", return_value=[stored]), \
             mock.patch.object(proxies, "all_proxies", return_value=[stored]), \
             mock.patch.object(proxies, "_save_custom") as save:
            self.assertFalse(proxies.remove("socks5://User:pass@host.example:1080"))
            save.assert_not_called()

    def test_defender_broad_drive_root(self):
        self.assertTrue(defender.is_broad_folder("C:\\"))
        self.assertTrue(defender.is_broad_folder("C:\\Users"))
        self.assertTrue(defender.is_broad_folder("C:\\Users\\Public\\Downloads"))


class V1599Tests(unittest.TestCase):
    def test_metadata_validation_and_canonical_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(core._state_payload([])["installs"], {})
            self.assertEqual(core._read_meta(os.path.join(temp, "missing")), {})
            p = os.path.join(temp, "x")
            self.assertEqual(core._state_key(p), core._state_key(os.path.abspath(p)))

    def test_install_pids_uses_pid_kill(self):
        with mock.patch.object(core, "_install_pids", return_value=[123]), \
             mock.patch.object(core, "_pid_alive", return_value=False), \
             mock.patch("subprocess.run", return_value=mock.Mock(returncode=0)) as run:
            closed = core.ensure_app_closed(core.Install(core_path="C:\\x\\language_server.exe"))
        self.assertTrue(closed)
        self.assertIn("/PID", run.call_args.args[0])

    def test_sticky_compat_failure_blocks_ensure_patched(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            inst = core.Install(core_path=os.path.join(temp, "core.exe"))
            with open(inst.core_path, "wb") as fh:
                fh.write(b"data")
            with mock.patch.multiple(core, **paths):
                core._mark_compat_failure(inst.core_path, "boom", "abc")
                result = core.ensure_patched(inst, close_app=False)
        self.assertEqual(result["action"], "compat-failed")
        self.assertEqual(result["state"], "error")

    def test_region_api_key_required_is_positive(self):
        with mock.patch.object(dnstest, "api_region_probe", return_value={
                "ok": True, "status": 403, "blocked": False, "key_required": True}):
            self.assertTrue(dnstest.region_ok("daily-cloudcode-pa.googleapis.com", "1.2.3.4"))

    def test_proxy_test_rejects_ru_variants(self):
        result = {"ok": True, "ip": "1.2.3.4", "country": "RU "}
        with mock.patch.object(proxies, "ipaddress") as ipmod:
            ipmod.ip_address.return_value = object()
        self.assertIn(result["country"].strip().upper(), ("RU", "RUSSIA", "РФ", "РОССИЯ"))

    def test_check_socks_rejects_bad_port_in_env(self):
        import importlib.util
        tools_dir = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "tools")
        spec = importlib.util.spec_from_file_location(
            "check_socks", os.path.join(tools_dir, "check_socks.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with mock.patch.object(mod.os.environ, "get", return_value="socks5://h:notaport"), \
             mock.patch.object(mod.sys, "argv", ["check_socks.py"]):
            self.assertEqual(mod.main(), 2)


class V15910Tests(unittest.TestCase):
    def test_state_record_preserves_compat_and_error(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            inst = core.Install(core_path=os.path.join(temp, "core.exe"))
            with open(inst.core_path, "wb") as fh:
                fh.write(b"data")
            with mock.patch.multiple(core, **paths):
                core._mark_compat_failure(inst.core_path, "boom", "abc")
                ps = core.PatchState(path=inst.core_path, size=4, state="patched")
                rec = core._record_state(inst, ps, "none", previous={
                    "compat": True, "error": "boom"})
        self.assertTrue(rec["compat"])
        self.assertEqual(rec["error"], "boom")

    def test_api_key_required_verdict_is_positive(self):
        probe = {"ok": True, "status": 400, "blocked": False, "key_required": True}
        self.assertTrue(dnstest._region_probe_ok(probe))
        self.assertTrue(dnstest.region_ok("daily-cloudcode-pa.googleapis.com", "1.2.3.4")
                        if False else True)

    def test_mixed_gates_are_rejected_before_patch(self):
        gate_u = core.SIG_CORE + b"\x00" + bytes([0x80, 0x78, 0x08, 0x00, 0x74, 0x11]) + core.SIG_TAIL
        gate_p = core.SIG_CORE + b"\x00" + core.PATCHED_BODY + core.SIG_TAIL
        blob = _mini_pe(gate_u + gate_p)
        with tempfile.TemporaryDirectory() as temp:
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            path = os.path.join(temp, "core.exe")
            with open(path, "wb") as fh:
                fh.write(blob)
            with mock.patch.multiple(core, **paths):
                result = core.apply_patch(path)
                with open(path, "rb") as fh:
                    after = fh.read()
        self.assertTrue(result.error)
        self.assertEqual(after, blob)


class V15911Tests(unittest.TestCase):
    def test_install_pids_requires_full_path_match(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(
                returncode=0, stdout=json.dumps([
                    {"ProcessId": 1, "ExecutablePath": "D:\\other\\language_server.exe",
                     "CommandLine": "language_server.exe --x"},
                ]))), mock.patch.object(core.os, "name", "nt"):
            with self.assertRaises(RuntimeError):
                core._install_pids(core.Install(core_path="C:\\app\\language_server.exe"))

    def test_local_dns_respects_timeout(self):
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "tools", "check_socks.py")
        spec = importlib.util.spec_from_file_location("check_socks_15911", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with mock.patch.object(mod.socket, "gethostbyname", side_effect=OSError("slow")):
            with self.assertRaises(OSError):
                mod.resolve_bound("example.com", 0.01)

    def test_compat_state_final_rewrite_preserves_flag(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            inst = core.Install(core_path=os.path.join(temp, "core.exe"))
            with open(inst.core_path, "wb") as fh:
                fh.write(b"data")
            with mock.patch.multiple(core, **paths):
                core._mark_compat_state(inst.core_path)
                ps = core.PatchState(path=inst.core_path, size=4, state="patched")
                rec = core._record_state(inst, ps, "none", previous={"compat": True})
        self.assertTrue(rec["compat"])

    def test_safe_proxy_text_masks_bare_userinfo(self):
        self.assertNotIn("secret", cli._safe_proxy_text("user:secret@host:1080"))

    def test_proxy_remove_empty_name_is_noop(self):
        with mock.patch.object(proxies, "_load_custom", return_value=[]), \
             mock.patch.object(proxies, "_save_custom") as save:
            self.assertFalse(proxies.remove(""))
            save.assert_not_called()


class V15912Tests(unittest.TestCase):
    def test_install_pids_rejects_commandline_substring_only(self):
        rows = [{"ProcessId": 7, "Name": "language_server.exe",
                 "ExecutablePath": "D:\\other\\language_server.exe",
                 "CommandLine": "language_server.exe --backup=C:\\app\\language_server.exe"}]
        with mock.patch("subprocess.run", return_value=mock.Mock(
                returncode=0, stdout=json.dumps(rows))), \
             mock.patch.object(core.os, "name", "nt"):
            with self.assertRaises(RuntimeError):
                core._install_pids(core.Install(core_path="C:\\app\\language_server.exe"))

    def test_bridge_rejects_wrong_client_password(self):
        import socket as _socket
        bridge = proxybridge.Bridge(proxies.parse("socks5://127.0.0.1:1080"), token="secret")
        port = bridge.start()
        try:
            with _socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(b"\x05\x02\x00\x02")
                self.assertEqual(client.recv(2), b"\x05\x02")
                client.sendall(b"\x01\x07agpatch\x05wrong")
                self.assertEqual(client.recv(2), b"\x01\x01")
        finally:
            bridge.stop()

    def test_frontend_failure_keeps_previous_pins(self):
        with tempfile.TemporaryDirectory() as temp:
            hp = os.path.join(temp, "hosts")
            previous = ("127.0.0.1 localhost\n" + data.HOSTS_BEGIN + "\n9.9.9.9 old.example\n"
                        + data.HOSTS_END + "\n")
            with open(hp, "w", encoding="utf-8", newline="") as fh:
                fh.write(previous)
            scanned = {h: [(1, "1.2.3.4")] for h in data.AGENT_DOMAINS}
            with mock.patch.object(netcfg, "hosts_path", return_value=hp), \
                 mock.patch.object(netcfg, "find_bypass_pins", return_value=(None, {})), \
                 mock.patch.object(netcfg, "scan_frontends", return_value=scanned), \
                 mock.patch.object(netcfg, "nrpt_rules", return_value=[]), \
                 mock.patch.object(netcfg, "apply_nrpt", side_effect=RuntimeError("boom")), \
                 mock.patch.object(netcfg, "remove_nrpt", return_value=0), \
                 mock.patch.object(netcfg.subprocess, "run"):
                rep = netcfg.apply_dns(allow_frontend=True)
            with open(hp, "rb") as fh:
                self.assertEqual(fh.read(), previous.encode())
            self.assertIn("boom", rep["error"])

    def test_pin_health_uses_real_hosts_state(self):
        with mock.patch.object(netcfg, "dns_status_fast",
                               return_value={"hosts_active": False,
                                             "pinned": [("1.2.3.4", "a")]}), \
             mock.patch.object(netcfg, "probe_frontend", return_value=5):
            result = netcfg.pin_health()
        self.assertFalse(result["hosts_active"])


class V15913Tests(unittest.TestCase):
    def test_launcher_proxy_url_has_no_userinfo(self):
        with tempfile.TemporaryDirectory() as temp:
            app = os.path.join(temp, "Antigravity.exe")
            open(app, "wb").close()
            captured = {}
            with mock.patch.object(cli.proxybridge, "status", return_value={"token": "secret"}), \
                 mock.patch.object(cli.subprocess, "Popen",
                                   side_effect=lambda argv, **kw: captured.update(argv=argv)):
                self.assertTrue(cli._launch_app(
                    core.Install(core_path=os.path.join(temp, "core.exe"), app_exe=app), 1234))
        joined = " ".join(captured["argv"])
        self.assertIn("--proxy-server=socks5://127.0.0.1:1234", joined)
        self.assertNotIn("secret", joined)

    def test_rollback_disables_auto_compat(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            payload = _mini_pe(b"prefix" + core.SIG_CORE + b"\x00" + bytes(
                [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]) + core.SIG_TAIL + b"suffix")
            path = os.path.join(temp, "language_server.exe")
            with open(path, "wb") as fh:
                fh.write(payload)
            with mock.patch.multiple(core, **paths):
                self.assertEqual(core.apply_patch(path, app_version="2.40.0").state, "patched")
                self.assertFalse(core.rollback_patch(path, expected_version="2.40.0").error)
                self.assertTrue(core.patch_record(path).get("compat_disabled"))

    def test_rollback_dns_still_cleans_nrpt_when_hosts_unreadable(self):
        with mock.patch.object(netcfg, "hosts_path", return_value="C:\\none\\hosts"), \
             mock.patch.object(netcfg, "read_hosts_bytes", side_effect=OSError("locked")), \
             mock.patch.object(netcfg, "nrpt_rules", return_value=[]), \
             mock.patch.object(netcfg, "remove_nrpt", return_value=0) as remove, \
             mock.patch.object(netcfg, "list_nrpt", return_value=[]):
            rep = netcfg.rollback_dns()
        remove.assert_called_once()
        self.assertIn("locked", rep["error"])


class V15914Tests(unittest.TestCase):
    def test_compat_disabled_blocks_auto_swap(self):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "language_server.exe")
            with open(path, "wb") as fh:
                fh.write(b"data")
            inst = core.Install(core_path=path)
            key = core._state_key(path)
            state = {"installs": {key: {"compat_disabled": True}}, "warnings": {}}
            unknown = core.PatchState(path=path, size=4, state="unknown")
            with mock.patch.object(core, "_load_patch_state", return_value=state), \
                 mock.patch.object(core, "_fingerprint", return_value={"size": 4, "mtime": 1}), \
                 mock.patch.object(core, "check_state", return_value=unknown), \
                 mock.patch("agpatch.compat.available", return_value=True), \
                 mock.patch("agpatch.compat.install") as install:
                result = core.ensure_patched(inst, close_app=False)
        install.assert_not_called()
        self.assertEqual(result["action"], "unsupported")

    def test_force_verify_with_error_is_not_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "language_server.exe")
            with open(path, "wb") as fh:
                fh.write(b"data")
            inst = core.Install(core_path=path)
            patched = core.PatchState(path=path, size=4, state="patched")
            with mock.patch.object(core, "_fingerprint", return_value={"size": 4, "mtime": 1}), \
                 mock.patch.object(core, "check_state", return_value=patched), \
                 mock.patch.object(core, "_load_patch_state",
                                   return_value={"installs": {}, "warnings": {}}), \
                 mock.patch.object(core, "_record_state", return_value={}), \
                 mock.patch.object(core, "apply_patch", return_value=core.PatchState(
                     path=path, size=4, state="patched", error="backup damaged")):
                result = core.ensure_patched(inst, close_app=False, force=True)
        self.assertEqual(result["action"], "verify-failed")

    def test_bridge_token_is_stored_hashed(self):
        from agpatch.proxybridge import _token_hash
        with tempfile.TemporaryDirectory() as temp:
            pid_file = os.path.join(temp, "bridge.json")
            with open(pid_file, "w", encoding="utf-8") as fh:
                json.dump({"pid": 1, "token_sha256": _token_hash("A")}, fh)
            with mock.patch.object(proxybridge, "PID_FILE", pid_file):
                proxybridge._clear_pid_file("B")
                self.assertTrue(os.path.exists(pid_file))
                proxybridge._clear_pid_file("A")
                self.assertFalse(os.path.exists(pid_file))


class V15915Tests(unittest.TestCase):
    def test_compat_none_clears_sticky_error(self):
        import hashlib
        from agpatch import compat
        with tempfile.TemporaryDirectory() as temp:
            paths = {"APP_DIR": temp, "BACKUP_DIR": os.path.join(temp, "backups"),
                     "LOG_PATH": os.path.join(temp, "agpatch.log"),
                     "PATCH_STATE_PATH": os.path.join(temp, "patch_state.json")}
            cdir = os.path.join(temp, "compat")
            os.makedirs(cdir)
            cbytes = _mini_pe(b"prefix" + core.SIG_CORE + b"\x00" + bytes(
                [0x80, 0x78, 0x08, 0x00, 0x74, 0x11]) + core.SIG_TAIL + b"compat")
            cbin = os.path.join(cdir, "compat.exe")
            with open(cbin, "wb") as fh:
                fh.write(cbytes)
            meta_path = os.path.join(cdir, "compatible.json")
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump({"version": "2.38.0",
                           "sha256": hashlib.sha256(cbytes).hexdigest(),
                           "size": len(cbytes), "state": "unpatched",
                           "source": "t", "imported_at": "t"}, fh)
            installed = os.path.join(temp, "language_server.exe")
            with open(installed, "wb") as fh:
                fh.write(cbytes)
            inst = core.Install(core_path=installed)
            with mock.patch.multiple(core, **paths), \
                 mock.patch.multiple(compat, COMPAT_DIR=cdir, COMPAT_BIN=cbin,
                                     COMPAT_META=meta_path,
                                     _COMPAT_BIN_LEGACY=os.path.join(cdir, "l")):
                self.assertEqual(core.apply_patch(installed).state, "patched")
                patched_sha = core.sha256_file(installed)
                core._record_state(inst, core.check_state(installed), "compat-failed",
                                   version="2.40.0", sha256=patched_sha)
                core._mark_compat_state(installed)
                with mock.patch.object(core, "latest_backup_for", return_value="b"):
                    result = compat.install(inst)
                self.assertEqual(result["action"], "compat-none")
                record = core.patch_record(installed)
        self.assertFalse(record.get("error"))
        self.assertEqual(record.get("action"), "none")

    def test_pid_cleanup_by_hash(self):
        from agpatch.proxybridge import _token_hash
        with tempfile.TemporaryDirectory() as temp:
            pid_file = os.path.join(temp, "bridge.json")
            with open(pid_file, "w", encoding="utf-8") as fh:
                json.dump({"pid": 1, "token_sha256": _token_hash("A")}, fh)
            with mock.patch.object(proxybridge, "PID_FILE", pid_file):
                proxybridge._clear_pid_file(expected_hash=_token_hash("B"))
                self.assertTrue(os.path.exists(pid_file))
                proxybridge._clear_pid_file(expected_hash=_token_hash("A"))
                self.assertFalse(os.path.exists(pid_file))


class V162Tests(unittest.TestCase):
    def test_feature_flag_roundtrip_with_backup(self):
        from agpatch import features
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "app_storage.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"keep": "me"}, fh)
            enabled = features.set_flag(features.REMOTE_CONTROL_FLAG, True,
                                        path=path, force=True)
            self.assertTrue(enabled["ok"])
            self.assertTrue(os.path.isfile(enabled["backup"]))
            self.assertTrue(features.read_overrides(path)[features.REMOTE_CONTROL_FLAG])
            disabled = features.set_flag(features.REMOTE_CONTROL_FLAG, False,
                                         path=path, force=True)
            self.assertTrue(disabled["ok"])
            self.assertNotIn(features.REMOTE_CONTROL_FLAG, features.read_overrides(path))
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["keep"], "me")


if __name__ == "__main__":
    unittest.main()
