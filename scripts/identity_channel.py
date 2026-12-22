"""Admission check for deployments that use owner RPC over UDP.

Platform RBAC must prevent application identities from writing the approval.
The check consumes an independent platform assessment, never application labels
as proof of network encryption.
"""
import argparse
import json
import subprocess
import sys
import time


def validate(approval, cluster, namespace, nodes, now):
    if not cluster or not namespace or not nodes or any(not uid for uid in nodes):
        raise ValueError("missing cluster, namespace or node identity")
    if (approval.get("cluster_uid") != cluster or approval.get("namespace_uid") != namespace
            or approval.get("node_uids") != sorted(nodes)):
        raise ValueError("unverified deployment scope")
    if (approval.get("protection") not in ("cni-encryption", "approved-encrypted-transport")
            or approval.get("udp_7947") is not True or approval.get("same_node") is not True
            or approval.get("cross_node") is not True):
        raise ValueError("unverified identity transport")
    start, end = approval.get("verified_at"), approval.get("expires_at")
    if type(start) is not int or type(end) is not int or not start <= now < end:
        raise ValueError("invalid assessment interval")


def read(context, *args):
    result = subprocess.run(["kubectl", "--context", context, "get", *args, "-o", "json"],
                            check=True, capture_output=True, timeout=15)
    return json.loads(result.stdout)


def require_readonly(context, namespace, account):
    if not account or read(context, "serviceaccount", account, "-n", namespace)["metadata"]["name"] != account:
        raise ValueError("unverified workload service account")
    for verb in ("create", "update", "patch", "delete", "deletecollection"):
        resource = "configmaps" if verb in ("create", "deletecollection") else "configmaps/traffic-guard-identity-channel"
        result = subprocess.run([
            "kubectl", "--context", context, "auth", "can-i", verb, resource, "-n", "kube-system",
            f"--as=system:serviceaccount:{namespace}:{account}",
            "--as-group=system:serviceaccounts", f"--as-group=system:serviceaccounts:{namespace}",
            "--as-group=system:authenticated",
        ], capture_output=True, timeout=15)
        if result.returncode != 1 or result.stdout.strip() != b"no":
            raise ValueError("cannot exclude write access to channel assessment")


def check(context, namespace, account):
    target = read(context, "namespace", namespace)["metadata"]
    cluster = read(context, "namespace", "kube-system")["metadata"]["uid"]
    approval = read(context, "configmap", "traffic-guard-identity-channel", "-n", "kube-system")
    nodes = [node["metadata"]["uid"] for node in read(context, "nodes")["items"]]
    require_readonly(context, namespace, account)
    validate(json.loads(approval["data"]["assessment.json"]), cluster, target["uid"], nodes, time.time())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--service-account", required=True)
    options = parser.parse_args()
    try:
        check(options.context, options.namespace, options.service_account)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError):
        sys.exit("identity deployment blocked: transport assessment missing or invalid")
