"""Pure guarded configuration and mocked runtime/API tests. No containers."""

import ast
import hashlib
import inspect
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
import tls_checks  # noqa: E402,F401
import trino_proxy  # noqa: E402


class ProxyConfiguration(unittest.TestCase):
    def test_registered_baseline_probes_match_api_and_are_mandatory(self):
        import probe

        main = ast.parse(inspect.getsource(probe.main))
        signature = inspect.signature(probe.probe)
        registered = set()
        for call in ast.walk(main):
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == "probe"
            ):
                signature.bind(*call.args, **{k.arg: k.value for k in call.keywords})
                registered.add(ast.literal_eval(call.args[0]))
        expected = next(
            ast.literal_eval(node.value)
            for node in ast.walk(main)
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "expected" for t in node.targets)
        )
        self.assertIn("Trino_proxy_JWT_negatives", registered)
        self.assertIn("Trino_ingress_hybrid_SQL", registered)
        self.assertLessEqual(registered, expected)

    def test_baseline_starts_frontend_before_waiting_for_trino(self):
        import probe

        events = []
        with (
            patch.object(probe, "compose", side_effect=lambda *a, **k: events.append(a)),
            patch.object(probe, "hosts"),
            patch.object(probe, "wait", side_effect=lambda label, *a: events.append((label,))),
            patch.object(probe.subprocess, "check_output", return_value=b"[{}]"),
            patch.object(probe.subprocess, "run"),
            patch.object(probe, "check_container_config"),
            patch.object(
                probe,
                "http",
                side_effect=[
                    (204, None),
                    (400, "signature mismatch"),
                    (201, {"warehouse-id": "w"}),
                ],
            ),
            patch.object(probe, "record"),
            patch.object(probe, "probe"),
            patch("sail_probe.ready"),
        ):
            self.assertEqual(probe.start(), "w")
        startup = ("up", "-d", "trino", "trino-proxy", "sail", "sail-proxy")
        self.assertLess(events.index(startup), events.index(("Trino over HTTPS",)))

    def test_exact_guarded_listeners_and_jwt_preserve_internal_trust(self):
        root = Path(__file__).resolve().parents[1]
        with TemporaryDirectory() as directory:
            path = Path(directory)
            for name in ("config.properties", "node.properties"):
                (path / name).write_text((root / "integration/trino" / name).read_text())
            config = path / "config.properties"
            config.write_text(
                config.read_text() + "http-server.authentication.jwt.key-file=/public.pem\n"
            )
            trino_proxy.configure(path)
            values = dict(
                line.split("=", 1)
                for line in config.read_text().splitlines()
                if line and not line.startswith("#")
            )
            self.assertEqual({k: values[k] for k in trino_proxy.SETTINGS}, trino_proxy.SETTINGS)
            self.assertEqual(values["http-server.authentication.jwt.key-file"], "/public.pem")
            self.assertEqual(
                values["internal-communication.https.truststore.path"], "/run/tls/ca.crt"
            )
            nodes = dict(
                line.split("=", 1) for line in (path / "node.properties").read_text().splitlines()
            )
            self.assertEqual(nodes["node.bind-ip"], "127.0.0.1")
            self.assertEqual(nodes["node.internal-address"], "127.0.0.1")
            self.assertNotIn("node.ip", nodes)

    def test_duplicate_properties_fail_instead_of_changing_guard_interpretation(self):
        with self.assertRaises(ValueError):
            trino_proxy.properties("key=one\nkey=two\n", {"other": "value"})

    def test_compose_uses_pinned_profile_and_separate_key_mount(self):
        root = Path(__file__).resolve().parents[1]
        services = yaml.safe_load((root / "integration/compose.yaml").read_text())["services"]
        front = services["trino-proxy"]
        self.assertEqual(front["network_mode"], "service:trino")
        self.assertEqual(front["environment"]["NGINX_CRYPTO_PROFILE"], "hybrid-pq")
        self.assertNotIn("networks", front)
        self.assertFalse(front.get("ports"))
        self.assertEqual(services["trino"]["environment"], {"TRINO_UBI_INGRESS": "loopback-proxy"})
        self.assertEqual(
            front["volumes"],
            [
                "../.sources/nginx-ubi/examples/profiles/trino/nginx.conf:/etc/nginx/profile/nginx.conf:ro",
                "../.runtime/tls/trino-proxy:/etc/nginx/tls:ro",
            ],
        )

    def test_jwt_refusals_and_forwarded_header_positive_control(self):
        seen = []

        def request(headers):
            seen.append(headers)
            return 200 if headers["Authorization"] == "Bearer header.claims.signature" else 401

        result = trino_proxy.jwt_negatives(request, "header.claims.signature")
        self.assertEqual(len(result), 7)
        self.assertEqual(result["valid-spoofed-forwarding"], 200)
        self.assertTrue(all(v == 401 for k, v in result.items() if k != "valid-spoofed-forwarding"))
        self.assertEqual(seen[-1]["X-Forwarded-Proto"], "http")
        with self.assertRaises(AssertionError):
            trino_proxy.jwt_negatives(lambda _: 200, "header.claims.signature")

    def test_proxy_replacement_rejects_empty_or_foreign_container_ids(self):
        for value in (
            {"Id": "", "Config": {"Labels": {"datopsis.idp-bakeoff": "true"}}},
            {"Id": "a" * 64, "Config": {"Labels": {"other": "true"}}},
        ):
            with (
                self.subTest(value=value),
                patch(
                    "trino_proxy.subprocess.run",
                    return_value=SimpleNamespace(returncode=0, stdout=json.dumps([value])),
                ) as run,
            ):
                with self.assertRaises(AssertionError):
                    trino_proxy.launch(Mock(), Path("/tls"))
                self.assertEqual(run.call_count, 1)  # No delete or launch happened.


class IngressSQL(unittest.TestCase):
    def invoke(
        self, *, rows=None, uri="https://trino:8443/v1/statement/next", group="X25519MLKEM768"
    ):
        calls = []
        with TemporaryDirectory() as directory:
            root = Path(directory)
            profile = root / ".sources/nginx-ubi/container/crypto-profiles/hybrid-pq.profile"
            profile.parent.mkdir(parents=True)
            profile.write_text("groups=X25519MLKEM768:X25519\n")
            digest = hashlib.sha256(profile.read_bytes()).hexdigest()
            pages = [{"nextUri": uri}, {"data": [[42]] if rows is None else rows}]

            def run(args, **kwargs):
                calls.append((args, kwargs))
                if args[:2] == ["docker", "logs"]:
                    log = {
                        "request_id": "pq-sql-nonce",
                        "status": 200,
                        "tls_group": group,
                        "tls_protocol": "TLSv1.3",
                        "tls_cipher": "TLS_AES_256_GCM_SHA384",
                    }
                    return SimpleNamespace(stdout=json.dumps(log) + "\n", stderr="sha256=" + digest)
                payload = json.dumps(pages.pop(0)).encode()
                return SimpleNamespace(
                    stdout=b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(payload)).encode()
                    + b"\r\n\r\n"
                    + payload,
                    stderr=b"",
                )

            with (
                patch.object(trino_proxy, "ROOT", root),
                patch("uuid.uuid4", return_value=SimpleNamespace(hex="nonce")),
                patch.object(trino_proxy.subprocess, "run", side_effect=run),
            ):
                result = trino_proxy.hybrid_sql("jwt-token", root, "private", "frontend-id")
        return result, calls

    def test_exact_sql_rows_and_authenticated_verified_pagination(self):
        result, calls = self.invoke()
        self.assertEqual(result["rows"], [[42]])
        self.assertEqual(result["negotiated_tls"]["group"], "X25519MLKEM768")
        self.assertEqual(len(calls), 3)
        for args, kwargs in calls[:2]:
            self.assertNotIn("jwt-token", " ".join(args))
            self.assertIn(b"Authorization: Bearer jwt-token\r\n", kwargs["input"])
            self.assertIn("-verify_return_error", args)
            self.assertIn("-verify_hostname", args)
        self.assertTrue(calls[0][1]["input"].endswith(b"SELECT 42 AS pq_ingress_control"))
        self.assertTrue(calls[1][1]["input"].startswith(b"GET /v1/statement/next HTTP/1.1"))

    def test_wrong_rows_classical_selection_or_backend_pagination_fail(self):
        for changes in (
            {"rows": [[41]]},
            {"group": "X25519"},
            {"uri": "http://trino:8081/v1/statement/next"},
            {"uri": "https://trino:8444/v1/statement/next"},
        ):
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                self.invoke(**changes)


class EveryPeerExposure(unittest.TestCase):
    def test_namespace_stat_rejects_invalid_pid_and_inode(self):
        for pid in (0, -1, "100", None):
            with patch("trino_proxy.subprocess.check_output") as call:
                with self.subTest(pid=pid), self.assertRaises(ValueError):
                    trino_proxy.namespace_inode(pid)
                call.assert_not_called()
        for value in ("", "0", "not an inode"):
            with patch("trino_proxy.subprocess.check_output", return_value=value):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    trino_proxy.namespace_inode(100)

    def objects(self):
        target = {
            "Id": "a" * 64,
            "Name": "/trino",
            "HostConfig": {"PortBindings": {}},
            "State": {"Pid": 100},
            "NetworkSettings": {"Networks": {"private": {"IPAddress": "10.0.0.1"}}},
        }
        front = {
            "Id": "b" * 64,
            "Name": "/trino-proxy",
            "State": {"Pid": 101},
            "HostConfig": {
                "NetworkMode": "container:" + target["Id"],
                "ReadonlyRootfs": True,
                "PortBindings": {},
            },
            "Mounts": [
                {"Type": "bind", "Destination": d}
                for d in ["/etc/nginx/profile/nginx.conf", "/etc/nginx/tls"]
            ],
        }
        peers = [
            {"Id": c * 64, "Name": "/peer-" + c, "State": {"Pid": pid}}
            for c, pid in [("c", 102), ("d", 103)]
        ]
        return [target, front, *peers]

    def invoke(self, connected=False, published=False):
        objects = self.objects()
        namespaces = {100: 42, 101: 42, 102: 43, 103: 44}

        def output(args, **kwargs):
            if args[:3] == ["docker", "ps", "-q"]:
                return "\n".join(o["Id"] for o in objects)
            if args[:2] == ["docker", "inspect"]:
                return json.dumps(objects)
            if args[:2] == ["sudo", "stat"]:
                return str(namespaces[int(args[-1].split("/")[2])])
            return json.dumps(
                [
                    [ip, port, "CONNECTED" if connected else "refused"]
                    for ip, port in json.loads(args[-1])
                ]
            )

        listeners = {("tcp", "loopback", 8081), ("tcp", "loopback", 8444), ("tcp", "any", 8443)}
        if published:
            listeners.remove(("tcp", "loopback", 8081))
            listeners.add(("tcp", "any", 8081))
        with (
            patch("trino_proxy.subprocess.check_output", side_effect=output) as commands,
            patch("tls_checks.listeners", return_value=(listeners, [])),
        ):
            result = trino_proxy.no_bypass()
        return result, commands

    def test_both_ports_attempted_from_every_peer(self):
        result, calls = self.invoke()
        self.assertEqual(result["peer_count"], 2)
        self.assertEqual(set(result["attempts"]), {"peer-c", "peer-d"})
        for rows in result["attempts"].values():
            self.assertEqual({r[1] for r in rows}, {8081, 8444})
        self.assertEqual(
            sum(call.args[0][:2] == ["sudo", "nsenter"] for call in calls.call_args_list), 2
        )

    def test_one_reachable_backend_or_published_listener_fails(self):
        for flags in ({"connected": True}, {"published": True}):
            with self.subTest(flags=flags), self.assertRaises(AssertionError):
                self.invoke(**flags)

    def test_empty_identity_never_calls_docker(self):
        with patch("trino_proxy.subprocess.check_output") as call, self.assertRaises(ValueError):
            trino_proxy.no_bypass("")
        call.assert_not_called()
