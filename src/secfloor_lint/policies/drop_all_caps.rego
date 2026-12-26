# drop_all_caps.rego — Rule 3: DROP-ALL-CAPS
#
# Dockerfiles CANNOT express capability constraints — this is correct behaviour,
# not a gap. Capabilities are a runtime/orchestration concern. Only K8s and
# docker-compose are checked.
#
# K8s: securityContext.capabilities.drop must contain "ALL" (case-insensitive).
#      What may be added back is checked in restricted_pss.rego.
# compose: cap_drop must contain "ALL", cap_add may only hold NET_BIND_SERVICE,
#          and privileged must be off.

package secfloor.drop_all_caps

import rego.v1

import data.secfloor.helpers

# ── Kubernetes ───────────────────────────────────────────────────────────────
deny contains msg if {
    some c in helpers.containers
    drops := [upper(d) | d := helpers.context(c).capabilities.drop[_]]
    not "ALL" in drops
    msg := sprintf(
        "DROP-ALL-CAPS: K8s container '%s' — securityContext.capabilities.drop must contain 'ALL'",
        [helpers.container_name(c)],
    )
}

# ── docker-compose ────────────────────────────────────────────────────────────
deny contains msg if {
    input.services
    some svc_name, svc in input.services
    drops := [upper(d) | d := svc.cap_drop[_]]
    not "ALL" in drops
    msg := sprintf(
        "DROP-ALL-CAPS: compose service '%s' — cap_drop must contain 'ALL'",
        [svc_name],
    )
}

deny contains msg if {
    input.services
    some svc_name, svc in input.services
    add := svc.cap_add
    add != null
    not helpers.only_net_bind_service(add, {"NET_BIND_SERVICE", "CAP_NET_BIND_SERVICE"})
    msg := sprintf(
        "DROP-ALL-CAPS: compose service '%s' — cap_add may only list NET_BIND_SERVICE",
        [svc_name],
    )
}

deny contains msg if {
    input.services
    some svc_name, svc in input.services
    privileged := svc.privileged
    not privileged in {false, null}
    msg := sprintf(
        "DROP-ALL-CAPS: compose service '%s' — privileged gives every capability and must not be true",
        [svc_name],
    )
}
