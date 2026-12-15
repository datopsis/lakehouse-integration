"""Synthetic wire/public metadata only. No sockets, containers or packet tools."""

import io
import json
import os
import struct
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
import yaml  # noqa: E402
from tls_evidence import classify, docker_endpoints, hop, report, role, stop_worker  # noqa: E402
from tls_wire import HRR, packet_metadata, pcap_metadata, server_hello  # noqa: E402
from trino_variant import selected_lock_hash, selected_variant  # noqa: E402


def extension(kind, data):
    return struct.pack("!HH", kind, len(data)) + data


def hello(group=4588, *, key_size=1216, extra=b"", random=b"r" * 32, tls13=True):
    extensions = extra
    if tls13:
        extensions += extension(43, b"\x03\x04")
        extensions += extension(51, struct.pack("!HH", group, key_size) + b"k" * key_size)
    body = (
        b"\x03\x03"
        + random
        + b"\x00"
        + b"\x13\x02\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


def packet(payload):
    ip = bytearray(20)
    ip[0], ip[9] = 0x45, 6
    ip[12:16], ip[16:20] = b"\x0a\x00\x00\x02", b"\x0a\x00\x00\x03"
    tcp = bytearray(20)
    struct.pack_into("!HHI", tcp, 0, 5432, 40000, 123)
    tcp[12] = 0x50
    return bytes(ip + tcp) + payload


def pcap(packets, linktype=101):
    output = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 2048, linktype)
    for payload in packets:
        output += struct.pack("<IIII", 100, 500000, len(payload), len(payload)) + payload
    return output


class WireSelection(unittest.TestCase):
    def test_selected_hybrid_and_classical_groups(self):
        for group, expected in [(4588, "X25519MLKEM768"), (29, "X25519"), (23, "secp256r1")]:
            with self.subTest(group=group):
                row = server_hello(hello(group))
                self.assertEqual(row["group"], expected)
                self.assertEqual(row["protocol"], "TLSv1.3")
                self.assertEqual(row["cipher"], "TLS_AES_256_GCM_SHA384")
                self.assertEqual(row["handshake"], "full")

    def test_offered_groups_never_become_selected_groups(self):
        offered = extension(10, b"\x00\x02\x11\xec")
        self.assertEqual(server_hello(hello(29, extra=offered))["group"], "X25519")

    def test_retry_and_client_hello_do_not_count(self):
        self.assertIsNone(server_hello(hello(random=HRR)))
        value = bytearray(hello())
        value[5] = 1
        self.assertIsNone(server_hello(value))

    def test_psk_and_truncation_are_explicit(self):
        self.assertEqual(
            server_hello(hello(extra=extension(41, b"\x00\x00")))["handshake"], "PSK/resumed"
        )
        row = server_hello(hello()[:120])
        self.assertEqual(row["group"], "X25519MLKEM768")
        self.assertFalse(row["complete_hello"])
        self.assertIn("unknown", row["handshake"])
        self.assertIsNone(server_hello(hello()[:20]))

    def test_tls12_does_not_invent_a_key_exchange_group(self):
        row = server_hello(hello(tls13=False))
        self.assertEqual(row["protocol"], "TLSv1.2")
        self.assertIsNone(row["group"])
        self.assertEqual(classify(row["group"], row["protocol"]), "unknown")

    def test_unknown_group_stays_unknown(self):
        row = server_hello(hello(65000))
        self.assertEqual(row["group"], "unknown:65000")
        self.assertEqual(classify(row["group"], row["protocol"]), "unknown")

    def test_link_headers_and_retransmit_deduplication(self):
        ip = packet(hello())
        for kind, prefix in [(101, b""), (1, b"\0" * 14), (113, b"\0" * 16), (276, b"\0" * 20)]:
            with self.subTest(kind=kind):
                value = packet_metadata(prefix + ip, kind)
                self.assertEqual(value["server_ip"], "10.0.0.2")
                self.assertEqual(value["client_port"], 40000)
        rows = pcap_metadata(io.BytesIO(pcap([ip, ip])))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["timestamp"], 100.5)
        self.assertNotIn("key", rows[0])
        self.assertNotIn("kkkkkk", json.dumps(rows))

    def test_invalid_or_unbounded_pcap_fails(self):
        for value in (b"", b"x" * 24, pcap([packet(hello())])[:-10], pcap([b"x" * 2049])):
            with self.subTest(size=len(value)), self.assertRaises(ValueError):
                pcap_metadata(io.BytesIO(value))


class Attribution(unittest.TestCase):
    def test_gateway_catalog_shared_ip_does_not_invent_client_process(self):
        shared = "catalog-gateway (localhost/authz-serve:s1)+idp-catalog (localhost/lakekeeper-datopsis:s1)+idp-proxy (localhost/nginx-ubi:integration)"
        self.assertEqual(role(shared, 8445), "gateway")
        self.assertEqual(role(shared, 8181), "catalog")
        self.assertEqual(role(shared), "unknown")
        row, window = self.inputs()
        window["endpoints"]["10.0.0.3"] = [shared, "shared namespace"]
        result = report([row], [window], "arm64", {})
        self.assertEqual(result["rows"][0]["classification"], "unknown")
        self.assertIn("originating process unresolved", result["rows"][0]["reason"])

    def test_authz_and_postgres_shared_ip_uses_server_listener_port(self):
        server = "cedar (localhost/authz-serve:s1)+fga-postgres (localhost/postgresql-lakekeeper-ubi:integration)"
        self.assertEqual(role(server, 5432), "postgres")
        self.assertEqual(role(server, 8443), "cedar")
        row, window = self.inputs()
        row.update(server_port=8443, group="X25519")
        window["endpoints"]["10.0.0.2"] = [server]
        result = report([row], [window], "arm64", {})
        measured = result["rows"][0]
        self.assertEqual(measured["hop"], "H04")
        self.assertEqual(measured["classification"], "classical-residual")
        row["server_port"] = 5432
        self.assertEqual(report([row], [window], "arm64", {})["rows"][0]["hop"], "H10")

    def test_image_identity_overrides_misleading_idp_names(self):
        self.assertEqual(role("idp-proxy-rauthy (localhost/nginx-ubi:integration)"), "catalog")
        self.assertEqual(
            role("idp-catalog-rauthy (localhost/lakekeeper-ubi:integration)"), "lakekeeper"
        )
        self.assertEqual(role("gateway (localhost/authz-serve:s1)"), "gateway")

    def test_shared_namespace_retains_frontend_and_backend_identity(self):
        objects = [
            {
                "Id": "a" * 64,
                "Name": "/idp-proxy-rauthy",
                "Config": {"Image": "localhost/nginx-ubi:integration"},
                "HostConfig": {"NetworkMode": "private"},
                "NetworkSettings": {"Networks": {"private": {"IPAddress": "10.0.0.2"}}},
            },
            {
                "Id": "b" * 64,
                "Name": "/idp-catalog-rauthy",
                "Config": {"Image": "localhost/lakekeeper-authz:s1"},
                "HostConfig": {"NetworkMode": "container:" + "a" * 64},
                "NetworkSettings": {"Networks": {}},
            },
        ]
        with patch(
            "tls_evidence.subprocess.check_output",
            side_effect=["a b", json.dumps(objects)],
        ):
            endpoints = docker_endpoints()
        self.assertEqual(len(endpoints["10.0.0.2"]), 2)
        self.assertEqual(role("+".join(endpoints["10.0.0.2"])), "lakekeeper")

    def inputs(self):
        row = {**packet_metadata(packet(hello()), 101), "timestamp": 100.5}
        window = {
            "start": 100,
            "end": 101,
            "success": True,
            "operation": "rows_masks",
            "endpoints": {"10.0.0.2": ["postgres"], "10.0.0.3": ["trino"]},
        }
        return row, window

    def test_real_operation_classifies_and_fills_missing_hops_as_unknown(self):
        row, window = self.inputs()
        result = report([row], [window], "arm64", {"trino-ubi": "a" * 40})
        measured = result["rows"][0]
        self.assertEqual(measured["classification"], "hybrid")
        self.assertEqual(measured["hop"], "H10")
        self.assertEqual(measured["owner"], "trino-ubi")
        self.assertEqual({r["hop"] for r in result["rows"]}, {f"H{i:02}" for i in range(1, 17)})
        self.assertTrue(all(r["classification"] == "unknown" for r in result["rows"][1:]))
        self.assertIn("never hybrid everywhere", result["scope"])

    def test_gateway_catalog_and_adapter_decisions_have_separate_hops(self):
        self.assertEqual(hop("trino", "gateway", 8445), "H07")
        self.assertEqual(hop("trino", "cedar", 8443), "H04")
        self.assertEqual(hop("lakekeeper", "cedar", 8443), "H09")
        self.assertEqual(hop("gateway", "catalog", 8181), "H08")
        self.assertEqual(hop("unknown", "gateway", 50051), "H12")

    def test_classical_has_measured_reason_and_owner(self):
        row, window = self.inputs()
        row["group"] = "X25519"
        measured = report([row], [window], "amd64", {})["rows"][0]
        self.assertEqual(measured["classification"], "classical-residual")
        self.assertIn("Measured classical", measured["reason"])
        self.assertEqual(measured["owner"], "trino-ubi")

    def test_negative_failed_and_unattributed_traffic_never_qualifies(self):
        row, window = self.inputs()
        for change in [
            {"operation": "TLS_certificate_negatives"},
            {"success": False},
            {"start": 102},
        ]:
            result = report([row], [window | change], "amd64", {})
            self.assertTrue(all(r["classification"] == "unknown" for r in result["rows"]))
        window["endpoints"].pop("10.0.0.3")
        self.assertEqual(
            report([row], [window], "amd64", {})["rows"][0]["classification"], "unknown"
        )

    def test_mixed_python_is_unknown_but_pyiceberg_window_is_attributed(self):
        row, window = self.inputs()
        window["endpoints"].pop("10.0.0.3")
        window["operation"] = "T2_pyiceberg_before_mutations"
        row["server_port"] = 8333
        window["endpoints"]["10.0.0.2"] = ["s3"]
        self.assertEqual(
            report([row], [window], "amd64", {})["rows"][0]["client"],
            "PyIceberg/PyArrowFileIO AWS C++ S3",
        )

    def test_missing_and_foreign_pids_are_never_signalled(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            with patch("tls_evidence.subprocess.run") as run:
                stop_worker(path)
                run.assert_not_called()
                (path / "pid").write_text("")
                with self.assertRaises(ValueError):
                    stop_worker(path)
                run.assert_not_called()
                (path / "pid").write_text(str(os.getpid()))
                with self.assertRaises(ValueError):
                    stop_worker(path)
                run.assert_not_called()


class JavaVariant(unittest.TestCase):
    def test_default_and_manual_only_selection(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(selected_variant(), "java25")
        for profile in ("", "t13", "phase-d3"):
            with (
                patch.dict(
                    os.environ, {"PROFILE": profile, "TRINO_JAVA_VARIANT": "java27-qualification"}
                ),
                self.assertRaises(ValueError),
            ):
                selected_variant()
        with patch.dict(
            os.environ, {"PROFILE": "pq-java27", "TRINO_JAVA_VARIANT": "java27-qualification"}
        ):
            self.assertEqual(selected_variant(), "java27-qualification")

    def test_selected_lock_uses_owner_validator_and_rejects_bad_digest(self):
        with patch("trino_variant.subprocess.check_output", return_value="a" * 64 + "\n") as call:
            self.assertEqual(selected_lock_hash(Path("/source"), "java27-qualification"), "a" * 64)
            self.assertIn("selected_lock('java27-qualification')", call.call_args.args[0][-1])
        with (
            patch("trino_variant.subprocess.check_output", return_value="not a digest"),
            self.assertRaises(ValueError),
        ):
            selected_lock_hash(Path("/source"), "java27-qualification")


class ManualJavaProfile(unittest.TestCase):
    def test_java27_is_on_demand_and_preserves_required_and_scheduled_defaults(self):
        root = Path(__file__).resolve().parents[1]
        dispatch = yaml.safe_load((root / ".github/workflows/t13.yml").read_text())
        triggers = dispatch.get("on", dispatch.get(True))
        self.assertEqual(set(triggers), {"schedule", "workflow_dispatch"})
        choice = triggers["workflow_dispatch"]["inputs"]["profile"]
        self.assertEqual(choice["default"], "t13")
        self.assertIn("pq-java27", choice["options"])
        native = yaml.safe_load((root / ".github/workflows/t13-native.yml").read_text())
        job = native["jobs"]["native"]
        self.assertEqual(
            job["env"]["TRINO_JAVA_VARIANT"],
            "${{ inputs.profile == 'pq-java27' && 'java27-qualification' || 'java25' }}",
        )
        step = next(s for s in job["steps"] if "auth_probe.py whole-stack" in s.get("run", ""))
        self.assertIn("inputs.profile == 'pq-java27'", step["if"])
        self.assertEqual(
            [r["arch"] for r in job["strategy"]["matrix"]["include"]], ["amd64", "arm64"]
        )
        self.assertNotIn("java27", (root / ".github/workflows/integration.yml").read_text())
