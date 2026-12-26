# restricted_pss.rego — Rule 5: RESTRICTED-PSS
#
# Enforces a subset of the Kubernetes restricted Pod Security Standard.
# Reference: https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted
#
# Applies to every resource with a pod spec (see helpers.rego), whatever its kind.
# A setting that must not be on has to be absent, null or false; anything else fails.
#
# Checks:
#   0. a workload kind has at least one container
#   1. podSpec.securityContext.runAsNonRoot == true
#   2. podSpec.securityContext.seccompProfile.type in {"RuntimeDefault", "Localhost"},
#      and no container sets another type
#   3. containers[c].securityContext.allowPrivilegeEscalation == false
#   4. containers[c].securityContext.capabilities drops "ALL" and adds back at most
#      NET_BIND_SERVICE
#   5. podSpec.hostPID, hostIPC, hostNetwork are not on
#   6. containers[c].securityContext.privileged is not on

package secfloor.restricted_pss

import rego.v1

import data.secfloor.helpers

_off := {false, null}

_resource := sprintf("%v '%v'", [input.kind, helpers.object_name])

_subject(c) := sprintf("%s container '%v'", [_resource, helpers.container_name(c)])

_good_seccomp(profile) if {
    profile.type in {"RuntimeDefault", "Localhost"}
}

# ── Check 0: there is something to check ─────────────────────────────────────
deny contains msg if {
    helpers.is_workload
    count(helpers.containers) == 0
    msg := sprintf("RESTRICTED-PSS: %s — has no containers", [_resource])
}

# ── Check 1: runAsNonRoot ────────────────────────────────────────────────────
deny contains msg if {
    some ps in helpers.pod_specs
    not helpers.context(ps).runAsNonRoot == true
    msg := sprintf("RESTRICTED-PSS: %s — podSpec.securityContext.runAsNonRoot must be true", [_resource])
}

# ── Check 2: seccompProfile ──────────────────────────────────────────────────
deny contains msg if {
    some ps in helpers.pod_specs
    profile := object.get(helpers.context(ps), "seccompProfile", null)
    not _good_seccomp(profile)
    msg := sprintf(
        "RESTRICTED-PSS: %s — podSpec.securityContext.seccompProfile.type must be set to 'RuntimeDefault' or 'Localhost'",
        [_resource],
    )
}

deny contains msg if {
    some c in helpers.containers
    profile := helpers.context(c).seccompProfile
    profile != null
    not _good_seccomp(profile)
    msg := sprintf(
        "RESTRICTED-PSS: %s — securityContext.seccompProfile.type must be 'RuntimeDefault' or 'Localhost'",
        [_subject(c)],
    )
}

# ── Check 3: allowPrivilegeEscalation ────────────────────────────────────────
deny contains msg if {
    some c in helpers.containers
    not helpers.context(c).allowPrivilegeEscalation == false
    msg := sprintf("RESTRICTED-PSS: %s — securityContext.allowPrivilegeEscalation must be false", [_subject(c)])
}

# ── Check 4: capabilities ────────────────────────────────────────────────────
deny contains msg if {
    some c in helpers.containers
    drops := [upper(d) | d := helpers.context(c).capabilities.drop[_]]
    not "ALL" in drops
    msg := sprintf("RESTRICTED-PSS: %s — securityContext.capabilities.drop must contain 'ALL'", [_subject(c)])
}

deny contains msg if {
    some c in helpers.containers
    add := helpers.context(c).capabilities.add
    add != null
    not helpers.only_net_bind_service(add, {"NET_BIND_SERVICE"})
    msg := sprintf(
        "RESTRICTED-PSS: %s — securityContext.capabilities.add may only list NET_BIND_SERVICE",
        [_subject(c)],
    )
}

# ── Check 5: host namespaces ─────────────────────────────────────────────────
deny contains msg if {
    some ps in helpers.pod_specs
    some field in {"hostPID", "hostIPC", "hostNetwork"}
    value := ps[field]
    not value in _off
    msg := sprintf("RESTRICTED-PSS: %s — %s must not be true", [_resource, field])
}

# ── Check 6: privileged ───────────────────────────────────────────────────────
deny contains msg if {
    some c in helpers.containers
    value := helpers.context(c).privileged
    not value in _off
    msg := sprintf("RESTRICTED-PSS: %s — securityContext.privileged must not be true", [_subject(c)])
}
