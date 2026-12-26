# non_root.rego — Rule 1: NON-ROOT
#
# The conftest Dockerfile parser produces input as a flat
# array of command objects (not nested by stage). Each object has:
#   Cmd (string), Stage (int), Value (array of strings), Flags, JSON, SubCmd
#
# For Dockerfiles: iterate input[_] to find all commands.
# For K8s: use pod_containers from helpers.rego.
# For compose: check input.services[name].user.

package secfloor.non_root

import rego.v1

import data.secfloor.helpers

# A user passes only when it is visibly not root: a plain name other than "root",
# or a UID above zero. Variables, quotes, escapes and signs are not resolved, so
# they fail. "user:group" is allowed; the part before ':' decides.
_is_non_root(user) if {
    is_string(user)
    name := split(user, ":")[0]
    regex.match(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`, name)
    lower(name) != "root"
    not regex.match(`^0+$`, name)
}

_is_non_root(user) if {
    is_number(user)
    user > 0
}

# ── Dockerfile ──────────────────────────────────────────────────────────────
# Only the last stage runs. It inherits the user of the stages it builds on
# ("FROM <earlier stage>"); USER in any other stage has no effect.
_final_stage := max([cmd.Stage | some cmd in input; cmd.Cmd == "from"])

_stage_parents[cmd.Stage] := parents if {
    some cmd in input
    cmd.Cmd == "from"
    parents := {alias.stage |
        some alias in helpers.stage_aliases
        alias.name == lower(cmd.Value[0])
        alias.stage < cmd.Stage
    }
}

_runtime_chain := graph.reachable(_stage_parents, {_final_stage})

# USER values along that chain, in file order; the last one wins.
_runtime_users := [cmd.Value[0] |
    some cmd in input
    cmd.Cmd == "user"
    cmd.Stage in _runtime_chain
]

_has_from if {
    some cmd in input
    cmd.Cmd == "from"
}

# A --combine run is also a list, of {path, contents} entries.
_is_combined if {
    some entry in input
    entry.contents
}

deny contains msg if {
    is_array(input)
    not _is_combined
    not _has_from
    msg := "NON-ROOT: Dockerfile — no FROM instruction; it cannot be checked"
}

deny contains msg if {
    _final_stage >= 0
    count(_runtime_users) == 0
    msg := "NON-ROOT: Dockerfile — no USER instruction found for the final stage; container runs as root (implicit)"
}

deny contains msg if {
    user := _runtime_users[count(_runtime_users) - 1]
    not _is_non_root(user)
    msg := sprintf(
        "NON-ROOT: Dockerfile — last USER instruction is '%s'; it is root or cannot be resolved to a non-root user",
        [user],
    )
}

# ── Kubernetes ───────────────────────────────────────────────────────────────
# A container inherits the pod-level securityContext unless it sets the field;
# null counts as not set.
_effective(c, ps, field) := value if {
    value := helpers.context(c)[field]
    value != null
} else := value if {
    value := helpers.context(ps)[field]
    value != null
} else := null

deny contains msg if {
    some [ps, c] in helpers.pod_containers
    _effective(c, ps, "runAsNonRoot") != true
    msg := sprintf(
        "NON-ROOT: K8s container '%s' — securityContext.runAsNonRoot is not true",
        [helpers.container_name(c)],
    )
}

_positive(uid) if {
    is_number(uid)
    uid > 0
}

deny contains msg if {
    some [ps, c] in helpers.pod_containers
    uid := _effective(c, ps, "runAsUser")
    uid != null
    not _positive(uid)
    msg := sprintf(
        "NON-ROOT: K8s container '%s' — securityContext.runAsUser is not a UID above 0 (root)",
        [helpers.container_name(c)],
    )
}

# ── docker-compose ────────────────────────────────────────────────────────────
# compose input: input.services is an object keyed by service name.
_has_user(svc) if {
    svc.user != null
    svc.user != ""
}

deny contains msg if {
    input.services
    some svc_name, svc in input.services
    not _has_user(svc)
    msg := sprintf(
        "NON-ROOT: compose service '%s' — no 'user' field; container runs as root (implicit)",
        [svc_name],
    )
}

deny contains msg if {
    input.services
    some svc_name, svc in input.services
    _has_user(svc)
    not _is_non_root(svc.user)
    msg := sprintf(
        "NON-ROOT: compose service '%s' — user is '%v'; it is root or cannot be resolved to a non-root user",
        [svc_name, svc.user],
    )
}
