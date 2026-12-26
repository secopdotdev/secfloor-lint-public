# digest_pinned.rego — Rule 2: DIGEST-PINNED
#
#   The conftest Dockerfile parser produces input as a flat array.
#   FROM command: { "Cmd": "from", "Stage": N, "Value": ["image:tag@sha256:...", "AS", "alias"] }
#   The full image reference including digest is Value[0].
#   Multi-stage FROM: Value may be ["image", "AS", "alias"] — digest must be in Value[0].
#
# Strategy: the reference must end in "@sha256:" and 64 lower-case hex digits.
# Special cases: "scratch" is not a real image, and a FROM that names an earlier
# build stage pulls nothing; neither needs a digest.

package secfloor.digest_pinned

import rego.v1

import data.secfloor.helpers

_pinned(ref) if {
    is_string(ref)
    regex.match(`^[^\s@]+@sha256:[0-9a-f]{64}$`, ref)
}

# ── Dockerfile ──────────────────────────────────────────────────────────────
deny contains msg if {
    some cmd in input
    cmd.Cmd == "from"
    image_ref := cmd.Value[0]
    not image_ref == "scratch"
    not helpers.is_stage_ref(cmd)
    not _pinned(image_ref)
    msg := sprintf(
        "DIGEST-PINNED: Dockerfile FROM '%s' — must use @sha256: digest (e.g. image:tag@sha256:...)",
        [image_ref],
    )
}

# ── Kubernetes ───────────────────────────────────────────────────────────────
deny contains msg if {
    some c in helpers.containers
    image := object.get(c, "image", "")
    not _pinned(image)
    msg := sprintf(
        "DIGEST-PINNED: K8s container '%s' image '%v' — must use @sha256: digest",
        [helpers.container_name(c), image],
    )
}

# ── docker-compose ────────────────────────────────────────────────────────────
# A service without an "image" key is built here or completed by another file.
deny contains msg if {
    input.services
    some svc_name, svc in input.services
    "image" in object.keys(svc)
    not _pinned(svc.image)
    msg := sprintf(
        "DIGEST-PINNED: compose service '%s' image '%v' — must use @sha256: digest",
        [svc_name, svc.image],
    )
}
