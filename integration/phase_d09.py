"""On-demand D09: real per-team brokers; no required-path or owner-source edits.

All runtime observations run in native Actions. A failed broker prerequisite
stops before Sail: supervisor issuance is never an availability fallback here.
"""

import json
import os
import re
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import auth_fixture
import phase_d1 as d1
import phase_d2 as d2
import phase_d3 as d3
from phase_d09_capture import Capture
from phase_d09_diagnostics import Diagnostics
from phase_d09_trino import Renewal, observation_access

ROOT = Path(__file__).resolve().parents[1]
TEAMS = {"a": ("d1-reader", "lake-readers"), "b": ("d1-peer", "no-access")}
CASES = (
    "D09_provisioning",
    "D09_real_machine_claims",
    "D09_replacement_before_expiry",
    "D09_receiver_expiry_outage_recovery",
    "D09_renewal_membership",
    "D09_wrong_team",
    "D09_no_secret_disclosure",
    "D09_human_membership",
    "D09_trino_ordinary_renewal",
    "D09_trino_enforcing_renewal",
)


def wait_for(fn, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError("D09 bounded observation timed out")


def claim_summary(claims, client):
    """Record only public binding/lifetime fields, never bearer bytes."""
    assert claims["sub"] == client and claims["aud"] in (client, [client])
    assert any(k in claims for k in ("azp", "client_id")), "client binding missing: BLOCKED"
    assert all(claims[k] == client for k in ("azp", "client_id") if k in claims)
    assert 0 < claims["exp"] - claims["iat"] <= 900
    return {
        k: claims[k] for k in ("iss", "sub", "aud", "azp", "client_id", "iat", "exp") if k in claims
    }


def configure(provider, original):
    value = original(provider)
    path = provider.path / "bootstrap/users.json"
    users = json.loads(path.read_text())
    # Enabled, real user records; the broker receives no user password/token.
    for team, (_, group) in TEAMS.items():
        users.append({**users[0], "email": "renew-" + team + "@idp.test", "groups": [group]})
    users.append({**users[0], "email": "continuing-a@idp.test", "groups": ["lake-readers"]})
    import common

    common.write(path, users)
    keys = provider.path / "bootstrap/api_keys.json"
    common.write(keys, observation_access(json.loads(keys.read_text())))
    return value


class Brokers:
    def __init__(self, common, c):
        self.common, self.c = common, c
        self.run = common.run
        self.root = common.WORK / "d09"
        self.root.mkdir(mode=0o755)
        self.outputs, self.configs, self.tokens, self.initial = {}, {}, [], {}
        self.stop = threading.Event()
        self.thread = None
        self.clock_error = None
        self.renewals = {}

    def sql(self, text):
        return self.run(
            "docker",
            "exec",
            "-i",
            "fga-postgres",
            "psql",
            "-XAt",
            "-h",
            "/tmp",
            "-U",
            "postgres",
            "-d",
            "openfga",
            "-v",
            "ON_ERROR_STOP=1",
            input=text,
        )

    def read(self, team):
        path = self.outputs[team] / "catalog.jwt"
        result = subprocess.run(
            ["sudo", "cat", str(path)], capture_output=True, text=True, check=False
        )
        if result.returncode:
            return None
        token = result.stdout.strip()
        if token not in self.tokens:
            self.tokens.append(token)
            self.common.secret(token)
        return token

    def claims(self, token):
        return self.common.decode(token)[1]

    def receiver(self, token):
        return self.c.catalog.http.request(
            "GET",
            self.c.catalog.base + "/catalog/v1/config",
            headers={"Authorization": "Bearer " + token},
            params={"warehouse": d1.WAREHOUSE},
        ).status_code

    def start(self, team):
        import fixture

        fixture.container(
            "broker-" + team,
            "localhost/authz-serve:s1",
            ["token-broker"],
            env={
                "TOKEN_BROKER_CONFIG_FILE": "/config.json",
                "AUTHZ_DATABASE_URL_FILE": "/secrets/database",
                "AUTHZ_DATABASE_CA_FILE": "/ca/ca.pem",
            },
            mounts=[
                (self.root / (team + "-secrets"), "/secrets"),
                (self.root / (team + ".json"), "/config.json"),
                (self.root / "clock", "/clock"),
                (self.c.catalog.provider.ca, "/ca/ca.pem"),
            ],
            extra=[
                "--user",
                "10001:10001",
                "--pids-limit=64",
                "--memory=128m",
                "--ulimit",
                "core=0",
                "-v",
                f"{self.outputs[team]}:/run/team-token:rw",
            ],
            network="d09-brokers",
        )
        provider = self.c.catalog.provider
        # The process waits fail closed for the IdP network/clock to become ready.
        wait_for(lambda: self.read(team), 90)
        return provider

    def provision(self):
        provider = self.c.catalog.provider
        self.run("docker", "network", "create", "--internal", "d09-brokers")
        self.run("docker", "network", "connect", "--alias", "cedar", "d09-brokers", "fga-postgres")
        self.run(
            "docker",
            "network",
            "connect",
            "--alias",
            provider.hostname,
            "d09-brokers",
            provider.container,
        )
        users = provider.http.json("GET", provider.base + "/auth/v1/users", headers=provider.admin)
        for team in TEAMS:
            matches = [u for u in users if u["email"] == "renew-" + team + "@idp.test"]
            assert len(matches) == 1 and matches[0]["id"]
            self.renewals[team] = matches[0]
        clock = self.root / "clock"
        clock.mkdir(mode=0o755)
        self.run(
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            self.root / "clock-key",
        )
        self.run(
            "openssl",
            "pkey",
            "-in",
            self.root / "clock-key",
            "-pubout",
            "-out",
            clock / "public.pem",
        )
        self.thread = threading.Thread(target=self.clock_worker, daemon=True)
        # Start each broker only after an initial measurement from its container
        # namespace exists. Broker and receiver share this single runner kernel.
        self.thread.start()
        owner = urlsplit(self.run("sudo", "cat", self.common.WORK / "cedar-owner-db-url").strip())
        for team, (client, group) in TEAMS.items():
            output = self.root / (team + "-tokens")
            output.mkdir(mode=0o700)
            self.run(
                "sudo",
                "mount",
                "-t",
                "tmpfs",
                "-o",
                "size=64k,noexec,nosuid,nodev,uid=10001,gid=10001,mode=0700",
                "tmpfs",
                output,
            )
            self.outputs[team] = output
            secrets = self.root / (team + "-secrets")
            secrets.mkdir(mode=0o700)
            password = self.common.secret()
            role = "d09_broker_" + team
            self.sql(
                "CREATE ROLE "
                + role
                + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '"
                + password
                + "'; GRANT USAGE ON SCHEMA public TO "
                + role
                + "; GRANT SELECT, INSERT ON authz_audit TO "
                + role
                + ";"
            )
            database = owner._replace(
                netloc=role + ":" + password + "@" + owner.netloc.rsplit("@", 1)[1]
            ).geturl()
            decision = self.run("sudo", "cat", self.common.WORK / "gateway-key").strip()
            for name, value in (
                ("client", provider.client_secrets[client]),
                ("decision", decision),
                ("database", self.common.secret(database)),
            ):
                self.common.write(secrets / name, value)
                self.run("sudo", "chown", "10001:10001", secrets / name)
                self.run("sudo", "chmod", "0400", secrets / name)
            self.run("sudo", "chown", "10001:10001", secrets)
            config = {
                "issuer": provider.issuer,
                "token_endpoint": provider.discovery["token_endpoint"],
                "jwks_endpoint": provider.discovery["jwks_uri"],
                "audience": client,
                "client_id": client,
                "subject": client,
                "team": team,
                "team_group": group,
                "team_groups": [g for _, g in TEAMS.values()],
                "renewal_principal": "oidc~" + self.renewals[team]["id"],
                "scope": "openid",
                "output_directory": "/run/team-token",
                "client_secret_file": "/secrets/client",
                "decision_secret_file": "/secrets/decision",
                "serve_endpoint": "https://cedar:8443",
                "ca_file": "/ca/ca.pem",
                "clock_file": "/clock/evidence.jwt",
                "clock_public_key_file": "/clock/public.pem",
            }
            (self.root / (team + ".json")).write_text(json.dumps(config))
            (self.root / (team + ".json")).chmod(0o444)
            self.configs[team] = config
            self.start(team)
        return {
            "uid": 10001,
            "tmpfs": "per team, 64 KiB, broker rw; Sail directory ro",
            "audit": "separate SELECT/INSERT-only login per broker",
            "secrets": "private 0400 files",
            "renewal_principals": {t: c["renewal_principal"] for t, c in self.configs.items()},
            "clock": "measured shared-kernel clocks, fresh signed observations; not production NTP qualification",
        }

    def clock_worker(self):
        while not self.stop.is_set():
            try:

                def observe(item):
                    name, target = item
                    # Before the broker starts, measure the host: its container
                    # uses the same kernel/time namespace, checked below later.
                    started = time.time_ns()
                    if target is None:
                        observed = time.time_ns()
                    else:
                        observed = int(self.run("docker", "exec", target, "date", "+%s%N"))
                    finished = time.time_ns()
                    return name, {
                        "measured_at": finished // 1_000_000_000,
                        "offset_us": (observed - (started + finished) // 2) // 1000,
                        "uncertainty_us": (finished - started) // 2000 + 1,
                    }

                with ThreadPoolExecutor(max_workers=3) as pool:
                    nodes = dict(
                        pool.map(
                            observe,
                            (
                                ("broker", None),
                                ("rauthy", self.c.catalog.provider.container),
                                ("catalog", "catalog-gateway"),
                            ),
                        )
                    )
                assert all(
                    abs(n["offset_us"]) + n["uncertainty_us"] <= 2_500_000 for n in nodes.values()
                )
                now = int(time.time())
                assert all(now - n["measured_at"] <= 2 for n in nodes.values())
                evidence = {
                    "iss": "datopsis-clock-collector",
                    "aud": "token-broker",
                    "iat": now,
                    "exp": now + 3,
                    "jti": str(uuid.uuid4()),
                    "nodes": nodes,
                }
                value = d2.sign(self.common, self.root / "clock-key", evidence)
                path = self.root / "clock/evidence.partial"
                path.write_text(value)
                path.chmod(0o444)
                path.replace(self.root / "clock/evidence.jwt")
                self.clock_error = None
            except Exception as exc:  # no stale refresh on failure
                self.clock_error = type(exc).__name__
            self.stop.wait(0.25)

    def machine_claims(self):
        evidence = {}
        for team, (client, _) in TEAMS.items():
            token = self.read(team)
            summary = claim_summary(self.claims(token), client)
            assert summary["iss"] == self.c.catalog.provider.issuer
            assert self.receiver(token) == 200
            self.initial[team] = token
            boot = self.run(
                "docker", "exec", "broker-" + team, "cat", "/proc/sys/kernel/random/boot_id"
            )
            assert boot == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            evidence[team] = {"claims": summary, "verified_catalog_control": 200}
        return evidence

    def replacements(self):
        evidence, expected = {}, {}
        process = subprocess.Popen(
            [
                "sudo",
                "--preserve-env=GITHUB_ACTIONS",
                ROOT / ".venv/bin/python",
                "-I",
                ROOT / "integration/phase_d09_readers.py",
                self.outputs["a"],
                self.outputs["b"],
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            for team in TEAMS:
                old = self.initial[team]
                new = wait_for(lambda: t if (t := self.read(team)) and t != old else None, 650)
                observed = time.time()
                assert observed < self.claims(old)["exp"]
                assert self.receiver(new) == 200
                expected[team] = [old, new]
                mode = self.run("sudo", "stat", "-c", "%u %a", self.outputs[team] / "catalog.jwt")
                assert mode == "10001 400", mode
                evidence[team] = {
                    "old_exp": self.claims(old)["exp"],
                    "new_exp": self.claims(new)["exp"],
                    "observed_at": observed,
                    "mode_uid": mode,
                    "catalog_status": 200,
                }
            output, error = process.communicate(json.dumps(expected) + "\n", timeout=10)
            assert process.returncode == 0, self.common.clean(error)[-1000:]
            evidence["concurrent_readers"] = json.loads(output)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
        return evidence

    def outage_expiry(self):
        old = {t: self.read(t) for t in TEAMS}
        provider = self.c.catalog.provider
        self.run("docker", "stop", "--time", "10", provider.container)
        try:
            deadline = max(self.claims(t)["exp"] for t in old.values()) + 2
            while time.time() < deadline:
                for team in TEAMS:
                    token = self.read(team)
                    assert token is None or token == old[team], "publication during real IdP outage"
                time.sleep(1)
            # The receiver's cached JWKS can enforce the expired JWT without IdP.
            statuses = {t: self.receiver(token) for t, token in old.items()}
            assert all(s in (401, 403) for s in statuses.values()), statuses
            assert all(self.read(t) is None for t in TEAMS)
        finally:
            self.run("docker", "start", provider.container)
        recovered = {}
        for team in TEAMS:
            token = wait_for(lambda: self.read(team), 120)
            assert token != old[team] and self.receiver(token) == 200
            recovered[team] = self.claims(token)["exp"]
        # Recovery control rules out counting a dead/unreachable receiver as expiry.
        statuses_after_recovery = {t: self.receiver(token) for t, token in old.items()}
        assert all(s in (401, 403) for s in statuses_after_recovery.values())
        return {
            "expired_status": statuses_after_recovery,
            "fresh_control": 200,
            "old_exp": {t: self.claims(v)["exp"] for t, v in old.items()},
            "new_exp": recovered,
            "outage": "real Rauthy container stopped; no publication or extension",
        }

    def membership(self):
        provider = self.c.catalog.provider
        user = self.renewals["a"]
        assert isinstance(user["id"], str) and re.fullmatch(r"[A-Za-z0-9_-]+", user["id"])
        principal = "oidc~" + user["id"]
        url = provider.base + "/auth/v1/users/" + user["id"]
        original = provider.http.json("GET", url, headers=provider.admin)
        before = self.read("a")
        head = int(self.sql("SELECT COALESCE(max(id),0) FROM authz_audit;"))
        # Operator-only instrumentation in this disposable database: hold only
        # A's acquired audit event, after its genuine Rauthy grant and before its
        # final live-group check. No identity API or broker code is replaced.
        self.sql(
            "CREATE FUNCTION d09_hold_acquired() RETURNS trigger LANGUAGE plpgsql AS $$ "
            "BEGIN IF NEW.reason='broker_acquired' AND NEW.principal='" + principal + "' THEN "
            "PERFORM pg_advisory_xact_lock(909010001); END IF; RETURN NEW; END $$; "
            "CREATE TRIGGER d09_hold_acquired BEFORE INSERT ON authz_audit "
            "FOR EACH ROW EXECUTE FUNCTION d09_hold_acquired();"
        )
        lock = subprocess.Popen(
            [
                "docker",
                "exec",
                "-i",
                "fga-postgres",
                "psql",
                "-XAt",
                "-h",
                "/tmp",
                "-U",
                "postgres",
                "-d",
                "openfga",
                "-v",
                "ON_ERROR_STOP=1",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def release():
            if lock.stdin and not lock.stdin.closed:
                lock.stdin.close()
            lock.wait(timeout=5)
            assert lock.returncode == 0, "audit hold session failed"

        try:
            lock.stdin.write("SELECT pg_advisory_lock(909010001);\n")
            lock.stdin.flush()
            wait_for(
                lambda: (
                    self.sql(
                        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype='advisory' "
                        "AND objid=909010001 AND granted);"
                    )
                    == "t"
                ),
                5,
            )
            self.run("docker", "restart", "--time", "1", "broker-a")
            wait_for(
                lambda: (
                    self.sql(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE "
                        "usename='d09_broker_a' AND wait_event='advisory');"
                    )
                    == "t"
                ),
                5,
            )
            provider.http.json(
                "PUT",
                url,
                headers=provider.admin,
                json=dict(original, groups=[]),
                statuses=(200, 202),
            )
            acknowledged = time.monotonic()
            # Let the documented 250 ms live-group cache expire while the grant
            # is held; stay well inside the broker's five-second operation bound.
            time.sleep(0.35)
            release()

            def refused():
                return (
                    self.sql(
                        "SELECT EXISTS (SELECT 1 FROM authz_audit WHERE id > "
                        + str(head)
                        + " AND principal='"
                        + principal
                        + "' AND reason='broker_membership_refused');"
                    )
                    == "t"
                )

            wait_for(refused, 5)
            refused_s = time.monotonic() - acknowledged
            assert refused_s <= 5 and self.read("a") is None
            assert (
                self.sql(
                    "SELECT count(*) FROM authz_audit WHERE id > "
                    + str(head)
                    + " AND principal='"
                    + principal
                    + "' AND reason IN "
                    "('broker_publication_intent','broker_replaced');"
                )
                == "0"
            )
            time.sleep(5)
            assert self.read("a") is None and self.read("b")
            assert self.receiver(self.read("b")) == 200
        finally:
            if lock.poll() is None:
                release()
            provider.http.json(
                "PUT", url, headers=provider.admin, json=original, statuses=(200, 202)
            )
            self.sql(
                "DROP TRIGGER d09_hold_acquired ON authz_audit; DROP FUNCTION d09_hold_acquired();"
            )
        fresh = wait_for(lambda: self.read("a"), 60)
        assert self.receiver(fresh) == 200
        return {
            "refusal_s": refused_s,
            "unchanged_old_exp": self.claims(before)["exp"],
            "team_b_continues": True,
            "in_flight": "genuine Rauthy grant acquired; publication refused after live group removal",
            "publication_intents_after_removal": 0,
            "restored_control": 200,
        }

    def wrong_team(self):
        evidence = {}
        # Existing D3 team controls scope e/f to A/B; enforce it before use here.
        for client, table, remove in (
            ("d1-reader", "f", True),
            ("d1-peer", "f", False),
            ("d1-peer", "e", True),
        ):
            self.c.mutate(
                {
                    "op": "grant",
                    "grant": {
                        "subject": {"kind": "User", "id": "oidc~" + client},
                        "resource": {"kind": "Table", "id": self.c.state["ids"][table]},
                        "access": "select",
                    },
                    "remove": remove,
                }
            )
        for team, own, other in (("a", "e", "f"), ("b", "f", "e")):
            token = self.read(team)

            def request(table):
                return self.c.catalog.http.request(
                    "GET",
                    self.c.catalog.base
                    + "/catalog/v1/"
                    + self.c.state["warehouse_id"]
                    + "/namespaces/d1/tables/"
                    + table,
                    headers={"Authorization": "Bearer " + token},
                )

            assert request(own).status_code == 200
            status = request(other).status_code
            assert status in (401, 403, 404), status
            mounts = json.loads(self.run("docker", "inspect", "broker-" + team))[0]["Mounts"]
            assert not any(
                m["Source"] == str(self.outputs["b" if team == "a" else "a"]) for m in mounts
            )
            sail_mounts = json.loads(self.run("docker", "inspect", "sail-" + team))[0]["Mounts"]
            assert not any(
                m["Source"] == str(self.outputs["b" if team == "a" else "a"]) for m in sail_mounts
            )
            self.run(
                "docker",
                "exec",
                "sail-" + team,
                "/usr/bin/python3.12",
                "-c",
                "import os,errno\np='/run/team-token/.d09-read-only-probe'\n"
                "try: fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)\n"
                "except OSError as e: assert e.errno==errno.EROFS\n"
                "else: os.close(fd);os.unlink(p);raise AssertionError('token directory writable')\n",
            )
            evidence[team] = {
                "own": 200,
                "other": status,
                "other_team_mount": "absent",
                "sail_write_attempt": "EROFS",
            }
        return evidence

    def no_secrets(self):
        # Compare actual metadata/log/audit bytes before redaction; never upload dumps.
        audit = self.sql(
            "SELECT row_to_json(a)::text FROM authz_audit a WHERE action='token-broker:publish';"
        )
        values = list(self.common.SECRETS)
        checked = []
        for name in [*("broker-" + t for t in TEAMS), *("sail-" + t for t in TEAMS)]:
            obj = json.loads(self.run("docker", "inspect", name))[0]
            pid = str(obj["State"]["Pid"])
            metadata = self.run(
                "sudo", "cat", "/proc/" + pid + "/cmdline", "/proc/" + pid + "/environ"
            )
            log = subprocess.run(
                ["docker", "logs", name], capture_output=True, text=True, check=True
            )
            text = metadata + log.stdout + log.stderr + audit + json.dumps(obj["Config"])
            assert not any(v and v in text for v in values), (
                "secret disclosure in process/log/audit"
            )
            assert "eyJ" not in text, "JWT-shaped disclosure"
            checked.append(name)
        return {
            "inspected": checked,
            "surfaces": ["actual argv", "actual environment", "logs", "audit"],
            "artifacts": "final redaction/validation remains mandatory; no metadata dumps uploaded",
        }

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=10)
        for team in self.outputs:
            log = subprocess.run(
                ["docker", "logs", "broker-" + team], capture_output=True, text=True, check=False
            )
            self.common.save("broker-" + team + ".log.json", {"log": log.stdout + log.stderr})
            subprocess.run(
                ["docker", "rm", "-fv", "broker-" + team], capture_output=True, check=False
            )
        # Sail must be removed before its token directory can be unmounted.
        for team in self.outputs:
            subprocess.run(
                ["docker", "rm", "-fv", "sail-" + team], capture_output=True, check=False
            )
            self.run("sudo", "umount", self.outputs[team])


def main():
    evidence = json.loads((ROOT / "reports/phase-d09-pins.json").read_text())
    auth_fixture.PINS.update(evidence["effective"])
    d1.CASES = d3.CASES + CASES
    d3.CASES = d1.CASES
    d3.BLOCKED = {
        "D09_sail_token_file_reread": "BLOCKED until a retained Sail engine request proves use of the replacement; "
        "file replacement and fresh catalog controls alone do not prove engine rereading"
    }
    d1.BLOCKED = d3.BLOCKED
    common, s1 = auth_fixture.load("phase-d09")
    diagnostics = Diagnostics(common) if os.environ.get("D09_DIAGNOSTIC") == "true" else None
    brokers = []
    original_config = s1.Rauthy.config_rauthy
    original_profile = d1.storage_profile
    import fixture

    capture = Capture(common.WORK / "d09-s3-audit")
    capture.start()
    original_container = fixture.container
    original_sail_container = None

    def captured_container(name, image, *args, **kwargs):
        if name == "s3":
            args = ([*args[0], "-auditLogConfig=/audit/config.json"], *args[1:])
            kwargs["extra"] = [*kwargs.get("extra", []), "-v", f"{capture.path}:/audit:ro"]
        return original_container(name, image, *args, **kwargs)

    def debug_container(name, image, *args, **kwargs):
        if name.startswith("sail-"):
            env = dict(kwargs.get("env", {}), RUST_LOG="sail_catalog_iceberg=debug")
            for variable in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
                env.pop(variable, None)
            env["SAIL_CATALOG__LIST"] = env["SAIL_CATALOG__LIST"].replace(
                'warehouse="bakeoff"', 'warehouse="' + d1.WAREHOUSE + '"'
            )
            kwargs["env"] = env
        return original_sail_container(name, image, *args, **kwargs)

    def profile(*args, **kwargs):
        value = original_profile(*args, **kwargs)
        value["sts-endpoint"] = d2.METER.endpoint
        return value

    def query(catalog, token, sql):
        return json.loads(
            common.run(
                ROOT / ".sources/sail-venv/bin/python",
                ROOT / "integration/auth_sail_query.py",
                input=json.dumps({"token": token, "sql": sql}),
                env=dict(
                    os.environ,
                    GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=str(catalog.provider.ca),
                ),
            )
        )

    def human_membership(common, c, users, evidence):
        def observe():
            provider = c.catalog.provider
            subject = common.decode(users["a"])[1]["sub"]
            assert subject
            url = provider.base + "/auth/v1/users/" + subject
            original = provider.http.json("GET", url, headers=provider.admin)
            provider.http.json(
                "PUT",
                url,
                headers=provider.admin,
                json=dict(original, groups=[]),
                statuses=(200, 202),
            )
            acknowledged = time.monotonic()
            try:

                def refused():
                    result = query(c.catalog, users["a"], "SELECT 1 AS one")
                    assert result["status"] in ("OK", "PERMISSION_DENIED"), result["status"]
                    return result if result["status"] == "PERMISSION_DENIED" else None

                result = wait_for(refused, 5)
                elapsed = time.monotonic() - acknowledged
                assert elapsed <= 5
                continuing = common.secret(
                    provider.human(email="continuing-a@idp.test", password=provider.password)[
                        "access_token"
                    ]
                )
                other = query(c.catalog, continuing, "SELECT 1 AS one")
                assert other["status"] == "OK" and other["rows"] == [{"one": 1}]
                old = brokers[0].read("a")
                common.run("docker", "restart", "--time", "1", "broker-a")
                fresh = wait_for(
                    lambda: t if (t := brokers[0].read("a")) and t != old else None, 60
                )
                assert brokers[0].receiver(fresh) == 200
                assert (
                    query(c.catalog, users["a"], "SELECT 1 AS one")["status"] == "PERMISSION_DENIED"
                )
            finally:
                provider.http.json(
                    "PUT", url, headers=provider.admin, json=original, statuses=(200, 202)
                )
            return {
                "refusal_s": elapsed,
                "human_status": result["status"],
                "another_team_a_human_admission": "OK",
                "team_a_broker_continues": True,
            }

        c.record("D09_human_membership", observe, required=True)
        c.record("D09_no_secret_disclosure", brokers[0].no_secrets, required=True)
        assert capture.rows and not capture.errors, "S3 status capture did not work"
        # D3's subsequent short-query controls are not retained human-login
        # expiry tests. Renew only their supervisor-owned ingress JWT after the
        # long D09 window; never write a Sail machine token or restart Sail.
        for tokens in trino_logins:
            for user in tokens:
                fresh = common.secret(c.catalog.provider.human()["access_token"])
                assert "oidc~" + common.decode(fresh)[1]["sub"] == user
                tokens[user] = fresh

    def before_sail(common, c):
        broker = Brokers(common, c)
        brokers.append(broker)
        c.record("D09_provisioning", broker.provision, required=True)
        c.record("D09_real_machine_claims", broker.machine_claims, required=True)
        # Open the catalog in the retained engine before replacement. Fresh
        # client sessions below do not claim a retained Spark session.
        original_launch(c.catalog, {}, token_directories=broker.outputs)
        initial = {}
        for team, (client, _) in TEAMS.items():
            human = common.secret(
                c.catalog.provider.human(
                    **(
                        {}
                        if team == "a"
                        else {"email": "bob@idp.test", "password": c.catalog.provider.bob_password}
                    )
                )["access_token"]
            )
            head = int(broker.sql("SELECT COALESCE(max(id),0) FROM authz_audit;"))
            since = str(time.time())
            queries = {}
            for label, sql in (
                ("transport", "SELECT 1 AS one"),
                ("unprotected", "SELECT id FROM bakeoff.d1.a ORDER BY id"),
                ("protected", "SELECT id FROM bakeoff.d1.people ORDER BY id"),
            ):
                result = query(c.catalog, human, sql)
                if label == "transport":
                    assert result["status"] == "OK" and result["rows"] == [{"one": 1}]
                queries[label] = {
                    "status": result["status"],
                    "detail": str(result.get("detail", ""))[:1000],
                    "seconds": result["seconds"],
                }
            audit = broker.sql(
                "SELECT COALESCE(json_agg(row_to_json(a) ORDER BY a.id),'[]'::json) FROM ("
                "SELECT id, principal, decision, reason, result FROM authz_audit WHERE id > "
                + str(head)
                + " AND principal IN ('unauthenticated','oidc~"
                + client
                + "') ORDER BY id LIMIT 100) a;"
            )
            logs = subprocess.run(
                ["docker", "logs", "--since", since, "sail-" + team],
                capture_output=True,
                text=True,
                check=True,
            )
            initial[team] = {
                "queries": queries,
                "authz_audit": json.loads(audit),
                "sail_debug": (logs.stdout + logs.stderr)[-16000:],
                "s3_request_status": capture.since(since),
                "broker_token_exp": broker.claims(broker.read(team))["exp"],
                "captured_at": time.time(),
                "catalog_raw_requests": diagnostics.logs(
                    c.catalog.proxy, lambda s: '"request_uri":' in s, since=since
                )
                if diagnostics
                else [],
            }
        c.results["d09_sail_initial"] = initial
        c.save()
        c.record("D09_replacement_before_expiry", broker.replacements, required=True)
        c.record("D09_receiver_expiry_outage_recovery", broker.outage_expiry, required=True)
        c.record("D09_renewal_membership", broker.membership, required=True)
        c.record("D09_wrong_team", broker.wrong_team, required=True)
        c.record("D09_no_secret_disclosure", broker.no_secrets, required=True)

    import auth_sail
    import auth_trino

    trino_logins = []
    renewal = Renewal(common, diagnostics)
    original_trino_start = auth_trino.start

    def trino_start(catalog, key, tokens, *args, **kwargs):
        value = renewal.start(
            auth_trino, original_trino_start, catalog, key, tokens, *args, **kwargs
        )
        trino_logins.append(tokens)
        return value

    original_launch = auth_sail.launch
    original_sail_container = auth_sail.container

    def launch(catalog, team_tokens):
        assert not team_tokens and brokers, "no supervisor token fallback"
        # Already running since before token replacement; never recreate Sail.
        for team in TEAMS:
            obj = json.loads(common.run("docker", "inspect", "sail-" + team))[0]
            mounts = [m for m in obj["Mounts"] if m["Destination"] == "/run/team-token"]
            assert len(mounts) == 1 and not mounts[0]["RW"]
            assert mounts[0]["Source"] == str(brokers[0].outputs[team])
        return None

    def ordinary_renewal(common, c):
        head = (
            int(brokers[0].sql("SELECT COALESCE(max(id),0) FROM authz_audit;"))
            if diagnostics
            else 0
        )
        c.record("D09_trino_ordinary_renewal", lambda: renewal.check(0, c))
        if not diagnostics:
            return
        # Acceptance results above are immutable. Recovery observations are
        # diagnostic only, immediately before D3 removes the ordinary engine.
        try:
            diagnostics.snapshot(c, "ordinary_post_gate", brokers[0], head)
            diagnostics.recovery(renewal, c, brokers[0])
        except Exception as exc:
            c.results.setdefault("d09_diagnostic", {})["capture_error"] = common.clean(str(exc))
            c.save()

    def enforcing_renewal(common, c):
        c.record("D09_trino_enforcing_renewal", lambda: renewal.check(1, c))
        if diagnostics:
            diagnostics.snapshot(c, "enforcing_post_gate", brokers[0])

    d3.AFTER_TRINO_MEASUREMENTS = ordinary_renewal
    d3.AFTER_ENGINE_EXPIRY = enforcing_renewal
    d3.BEFORE_SAIL = before_sail
    d3.AFTER_SAIL = human_membership
    d3.DIAGNOSTICS = True
    d3.DIAG_EXTRA = capture.since
    d3.TEAM_TOKENS = lambda c: {}
    import catalog as catalog_module

    catalog_run = catalog_module.run
    try:
        with (
            patch.object(s1.Rauthy, "config_rauthy", lambda p: configure(p, original_config)),
            patch.object(d1, "storage_profile", profile),
            patch.object(auth_sail, "launch", launch),
            patch.object(auth_sail, "container", debug_container),
            patch.object(auth_trino, "start", trino_start),
            patch.object(fixture, "container", captured_container),
            patch.object(
                catalog_module,
                "run",
                lambda *args, **kwargs: (
                    diagnostics.catalog_run(catalog_run, *args, **kwargs)
                    if diagnostics
                    else catalog_run(*args, **kwargs)
                ),
            ),
        ):
            d1.run_d1(
                common, s1, extension=d3.extension, storage_hook=d2.METER.start, suite="phase-d09"
            )
    finally:
        try:
            for broker in brokers:
                broker.close()
        finally:
            d2.METER.close()
            capture.close()
            auth_fixture.cleanup(common)
            subprocess.run(
                ["docker", "network", "rm", "d09-brokers"], capture_output=True, check=False
            )


if __name__ == "__main__":
    assert __debug__, "Assertions must be enabled"
    main()
