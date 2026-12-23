import subprocess
import unittest
from unittest.mock import patch
import identity_channel as gate


class Channel(unittest.TestCase):
    def test_workload_cannot_change_approval(self):
        denied = subprocess.CompletedProcess([], 1, stdout=b"no\n")
        with (patch.object(gate, "read", return_value={"metadata":{"name":"guard"}}),
              patch.object(subprocess,"run",return_value=denied) as run):
            gate.require_readonly("test", "app", "guard")
            self.assertEqual([c.args[0][5] for c in run.call_args_list],
                             ["create","update","patch","delete","deletecollection"])
            for code,stdout in [(0,b"yes"),(1,b""),(2,b"no")]:
                run.side_effect=[denied,denied,subprocess.CompletedProcess([],code,stdout=stdout)]
                with self.assertRaises(ValueError):
                    gate.require_readonly("test", "app", "guard")
            with self.assertRaises(ValueError):
                gate.require_readonly("test", "app", None)

    def test_platform_evidence(self):
        approval = dict(cluster_uid="cluster", namespace_uid="app", node_uids=["a", "b"],
                        protection="cni-encryption", udp_7947=True, same_node=True, cross_node=True,
                        verified_at=10, expires_at=20)
        gate.validate(approval, "cluster", "app", ["b", "a"], 10)
        for delta in [dict(cluster_uid="foreign"), dict(namespace_uid="old"),
                      dict(node_uids=["a"]), dict(protection="hmac"), dict(udp_7947=False),
                      dict(cross_node=False), dict(same_node=False), dict(verified_at=12),
                      dict(expires_at=10), dict(verified_at=True)]:
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                gate.validate(approval | delta, "cluster", "app", ["a", "b"], 10)
        with self.assertRaises(ValueError):
            gate.validate({}, "cluster", "app", ["a", "b"], 10)


if __name__ == "__main__":
    unittest.main()
