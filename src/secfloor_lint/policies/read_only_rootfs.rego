# read_only_rootfs.rego — Rule 4: READ-ONLY-ROOTFS
#
# Dockerfiles CANNOT express read-only rootfs constraints — this is correct
# behaviour, not a gap. Read-only rootfs is a runtime/orchestration concern.
# Only K8s and docker-compose are checked.
#
# K8s: securityContext.readOnlyRootFilesystem must be true.
# compose: read_only must be true.

package secfloor.read_only_rootfs

import rego.v1

import data.secfloor.helpers

# ── Kubernetes ───────────────────────────────────────────────────────────────
deny contains msg if {
    some c in helpers.containers
    not helpers.context(c).readOnlyRootFilesystem == true
    msg := sprintf(
        "READ-ONLY-ROOTFS: K8s container '%s' — securityContext.readOnlyRootFilesystem must be true",
        [helpers.container_name(c)],
    )
}

# ── docker-compose ────────────────────────────────────────────────────────────
deny contains msg if {
    input.services
    some svc_name, svc in input.services
    not svc.read_only == true
    msg := sprintf(
        "READ-ONLY-ROOTFS: compose service '%s' — read_only must be true",
        [svc_name],
    )
}
