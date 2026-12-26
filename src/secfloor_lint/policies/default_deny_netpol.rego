# default_deny_netpol.rego — Rule 6: DEFAULT-DENY-NETWORKPOLICY
#
# REQUIRES --combine flag: conftest must receive all K8s manifests together so
# the policy can assert ABSENCE across the set.
#
# With --combine, input is an ARRAY of objects with shape:
#   { "path": "...", "contents": { <manifest object> } }
# So manifests are accessed via input[_].contents.kind etc.
#
# Logic:
#   1. Collect all workloads from the combined input.
#   2. A networking.k8s.io/v1 NetworkPolicy is a default deny when:
#      - contents.spec.podSelector selects every pod
#      - contents.spec.policyTypes includes both "Ingress" and "Egress"
#      - it has no ingress and no egress rules
#   3. Each namespace with a workload needs one; metadata.namespace unset
#      counts as "default".
#   4. Policies add up, so no policy that selects every pod there may have a rule
#      open to every address on every port.

package secfloor.default_deny_netpol

import rego.v1

_workload_kinds := {
    "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController",
    "Job", "CronJob",
}

_pod_spec_paths := {
    ["spec"],
    ["spec", "template", "spec"],
    ["spec", "jobTemplate", "spec", "template", "spec"],
    ["template", "spec"],
}

# Collect workload manifest entries from the combined input array.
_workloads contains m if {
    some m in input
    m.contents.kind in _workload_kinds
}

# Any other kind that carries containers runs pods too.
_workloads contains m if {
    some m in input
    m.contents.kind
    some path in _pod_spec_paths
    ps := object.get(m.contents, path, null)
    some field in {"containers", "initContainers", "ephemeralContainers"}
    ps[field]
}

_namespace(m) := namespace if {
    namespace := m.contents.metadata.namespace
    is_string(namespace)
    namespace != ""
} else := "default"

_policies contains m if {
    some m in input
    m.contents.kind == "NetworkPolicy"
    m.contents.apiVersion == "networking.k8s.io/v1"
    is_object(m.contents.spec)
}

# {}, or only empty matchLabels / matchExpressions: selects everything.
_selects_all(selector) if {
    is_object(selector)
    every key, value in selector {
        key in {"matchLabels", "matchExpressions"}
        value in {null, {}, []}
    }
}

_unset_or_empty(holder, key) if object.get(holder, key, null) in {null, []}

# Namespaces covered by a default-deny NetworkPolicy.
_denied_namespaces contains _namespace(m) if {
    some m in _policies
    _selects_all(m.contents.spec.podSelector)
    # policyTypes must include both Ingress and Egress
    "Ingress" in m.contents.spec.policyTypes
    "Egress" in m.contents.spec.policyTypes
    _unset_or_empty(m.contents.spec, "ingress")
    _unset_or_empty(m.contents.spec, "egress")
}

_any_port(rule) if _unset_or_empty(rule, "ports")

_any_port(rule) if {
    some port in rule.ports
    not port.port
}

_any_peer(rule, key) if _unset_or_empty(rule, key)

_any_peer(rule, key) if {
    some peer in rule[key]
    _wide(peer)
}

_wide(peer) if endswith(peer.ipBlock.cidr, "/0")

_wide(peer) if {
    _selects_all(peer.namespaceSelector)
    object.get(peer, "podSelector", null) in {null, {}}
}

_wide(peer) if count(peer) == 0

# Namespaces where some policy lets all traffic in or out of every pod.
_open_namespaces contains _namespace(m) if {
    some m in _policies
    selector := object.get(m.contents.spec, "podSelector", {})
    _selects_all(selector)
    some direction in [["ingress", "from"], ["egress", "to"]]
    some rule in m.contents.spec[direction[0]]
    _any_port(rule)
    _any_peer(rule, direction[1])
}

deny contains msg if {
    some w in _workloads
    namespace := _namespace(w)
    not namespace in _denied_namespaces
    msg := sprintf(
        "DEFAULT-DENY-NETWORKPOLICY: namespace '%s' contains workloads but no default-deny NetworkPolicy (spec.podSelector: {}, policyTypes: [Ingress, Egress], no ingress or egress rules)",
        [namespace],
    )
}

deny contains msg if {
    some w in _workloads
    namespace := _namespace(w)
    namespace in _open_namespaces
    msg := sprintf(
        "DEFAULT-DENY-NETWORKPOLICY: namespace '%s' has a NetworkPolicy that allows all traffic for every pod",
        [namespace],
    )
}
