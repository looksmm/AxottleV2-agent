"""Run by TestSubscriptionGatewayKit against the files actually embedded in the agent."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, sys.argv.pop())
import worker
from worker import edge


class Gateway(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        overlay = root / ".partner-edge"
        for name, value in {
            "ROOT": root, "OVERLAY": overlay, "GATE": overlay / "gateway",
            "OVERRIDE": root / "compose.override.yaml", "PENDING": overlay / ".agent-pending",
        }.items():
            self.enterContext(patch.object(worker, name, value))
        self.health = self.enterContext(patch.object(worker, "health"))
        self.cred = {"IP": "8.8.8.8", "Key": "a" * 64}
        self.job = {
            "CoreURL": "https://core.example.org", "Domain": "primary.example.org", "Prefix": "sub",
            "Origin": "1.1.1.1", "Target": self.cred["IP"],
            "KeySHA256": hashlib.sha256(self.cred["Key"].encode()).hexdigest(),
        }
        for name in ("Caddyfile", "compose.yml"):
            edge.write(root / name, (worker.HERE / name).read_bytes(), 0o644)
        edge.write(root / ".env", b"SUB_DOMAIN=primary.example.org\nSUB_ORIGIN=1.1.1.1\n", 0o600)
        edge.write(root / "page.env", b"APP_PORT=3010\nTRUST_PROXY=1\nCUSTOM_SUB_PREFIX=sub\n"
                   b"REMNAWAVE_PANEL_URL=https://remna.example.org\nREMNAWAVE_API_TOKEN=fixture\n", 0o600)
        self.key = root / "test-edge.json"
        edge.write(self.key, json.dumps(self.cred).encode(), 0o600)

    def stage(self):
        edge.stage(self.root, b"fixture", *worker.inputs(self.job, self.key), b"BEGIN CERTIFICATE", owner=None)

    def activate(self):
        worker.OVERRIDE.hardlink_to(worker.OVERLAY / worker.OVERRIDE.name)

    def test_existing_gateway_is_checked_without_mutation(self):
        self.assertEqual(worker.inspect(self.job), "missing")
        self.stage()
        with self.assertRaises((edge.SetupError, FileNotFoundError)):
            worker.inspect(self.job)
        self.activate()
        self.assertEqual(worker.inspect(self.job), "ready")
        self.health.assert_called_with(self.job, True)
        for changes in ({"Domain": "other.example.org"}, {"CoreURL": "https://other.example.org"},
                        {"Target": "8.8.4.4"}, {"Origin": "9.9.9.9"}, {"KeySHA256": "b" * 64},
                        {"KeySHA256": ""}, {"Prefix": ""}):
            with self.assertRaises(edge.SetupError):
                worker.inspect(self.job | changes)
        self.health.side_effect = ValueError()
        self.assertEqual(worker.inspect(self.job), "activation")
        self.assertTrue(worker.OVERRIDE.exists())
        (worker.GATE / "gate.json").chmod(0o644)
        with self.assertRaises(edge.SetupError):
            worker.inspect(self.job)

    def test_conflict_requires_manual_review(self):
        worker.OVERRIDE.symlink_to(self.root / "other")
        with self.assertRaises(edge.SetupError):
            worker.inspect(self.job)
        worker.OVERRIDE.unlink()
        with (self.root / ".env").open("a") as out:
            out.write("COMPOSE_FILE=alternate\n")
        with self.assertRaises(edge.SetupError):
            worker.inspect(self.job)

    def test_owned_staging_retries_but_restores_primary_after_failed_probe(self):
        self.stage()
        edge.write(worker.PENDING, worker.RELEASE.encode(), 0o400)
        self.assertEqual(worker.inspect(self.job), "missing")
        with patch.object(worker, "HERE", self.root), patch.object(worker, "docker") as command, \
                patch.object(edge, "activate", side_effect=lambda root: self.activate()), \
                patch.object(worker.time, "sleep"), patch.object(worker, "binary") as download:
            self.key.rename(self.root / "edge.json")
            self.health.side_effect = [ValueError()] * 3 + [None]
            with self.assertRaises(ValueError):
                worker.install(self.job)
            self.assertFalse(worker.OVERRIDE.exists())
            self.assertTrue(worker.PENDING.exists())
            self.health.assert_called_with(self.job, False)
            command.assert_called_once_with("compose", "-f", "compose.yml", "up", "-d", "--no-deps",
                                            "--pull", "never", "--wait", "--wait-timeout", "60", "caddy", timeout=90)
            self.health.side_effect = None
            worker.install(self.job)
            self.assertTrue(worker.OVERRIDE.exists())
            self.assertFalse(worker.PENDING.exists())
            download.assert_not_called()

    def test_live_mounts_health_and_foreign_volumes(self):
        def bind(src, target):
            return dict(Type="bind", Destination=target, Source=str(src), RW=False)

        volumes = [dict(Type="volume", Name="axottle-subscription_" + n, Destination="/" + n)
                   for n in ("data", "config")]
        def check(active):
            rows = ["page true healthy " + json.dumps([bind(self.root / "horizon", "/opt/app/frontend")]),
                    "caddy true none " + json.dumps(volumes + [bind(
                        (worker.OVERLAY if active else self.root) / "Caddyfile", "/etc/caddy/Caddyfile")])]
            if active:
                rows.append(worker.SERVICE + " true healthy " + json.dumps([bind(worker.GATE, "/opt/edge")]))
            with patch.object(worker, "docker", side_effect=[b"id\n" * len(rows), "\n".join(rows).encode()]):
                worker.containers(active)
        check(True)
        check(False)
        volumes[0]["Name"] = "foreign_data"
        with self.assertRaises(edge.SetupError):
            check(False)

    def test_release_is_pinned_before_extraction(self):
        self.assertEqual(hashlib.sha256((worker.HERE / "release-v1.pub").read_bytes()).hexdigest(),
                         edge.FINGERPRINT)
        with patch.object(worker, "HERE", self.root), patch.object(worker.platform, "machine", return_value="x86_64"), \
                patch.object(worker, "build_opener") as client, patch.object(edge, "verified_binary") as read:
            client.return_value.open.return_value.__enter__.return_value.read.side_effect = [b"sig", b"", b"bad", b""]
            with self.assertRaises(edge.SetupError):
                worker.binary()
            read.assert_not_called()
            self.assertEqual(client.return_value.open.call_count, 2)
            for call in client.return_value.open.call_args_list:
                self.assertTrue(call.args[0].startswith("https://github.com/looksmm/AxottleV2/releases/"))
        with self.assertRaises(edge.SetupError):
            worker.Redirects().redirect_request(None, None, None, None, None, "http://example.org/")


if __name__ == "__main__":
    unittest.main()
