# no_baked_secrets.rego — Rule 7: NO-BAKED-SECRETS
#
# Heuristic pattern matching on secret-like key names.
# The deny message includes the KEY NAME but NOT the value — this is intentional
# and enforced here. Never interpolate secret values into SARIF output.
#
# A key matches when, upper-cased and with "." and "-" read as "_", it contains
# PASSWORD, PASSWD, SECRET, TOKEN, API_KEY, APIKEY, PRIVATE_KEY, ACCESS_KEY,
# ACCOUNT_KEY, CREDENTIALS or AUTH, or has PASS or _PWD as a word.
# In a Secret manifest every data and stringData key counts.
#
# Verified conftest Dockerfile parser output format:
#   ENV KEY=VALUE (shell form): Value = ["KEY", "VALUE", "="]
#   ARG KEY=VALUE:              Value = ["KEY=VALUE"]
#
# A value is "literal" unless it is empty, a whole <placeholder>, or nothing but
# variable references in the syntax of the file it is in.

package secfloor.no_baked_secrets

import rego.v1

import data.secfloor.helpers

_secret_patterns := {
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY",
    "ACCESS_KEY", "ACCOUNT_KEY", "CREDENTIALS", "AUTH",
}

_normalised(name) := regex.replace(upper(name), `[.-]`, "_")

_is_secret_key(name) if {
    some pattern in _secret_patterns
    contains(_normalised(name), pattern)
}

_is_secret_key(name) if {
    regex.match(`(^|_)PASS($|_)|_PWD($|_)`, _normalised(name))
}

_is_placeholder(value) if regex.match(`^<[^<>]*>$`, value)

# $VAR, ${VAR}, ${VAR?message}, ${VAR:?message} and an empty default ${VAR:-}.
_is_shell_reference(value) if {
    regex.match(`^(\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*(:?\?[^{}]*|:?-)?\})+$`, value)
}

# Kubernetes expands only $(VAR).
_is_k8s_reference(value) if regex.match(`^(\$\([A-Za-z_][\w.-]*\))+$`, value)

# A literal in a Dockerfile, Compose file or Secret manifest.
_is_literal_value(value) if {
    value != ""
    not _is_placeholder(value)
    not _is_shell_reference(value)
}

# The Dockerfile parser keeps quotes. Inside double quotes a reference still
# expands; inside single quotes it is literal text.
_unquoted(value) := substring(value, 1, count(value) - 2) if {
    regex.match(`^".*"$`, value)
} else := "" if {
    value == "''"
} else := value

# ONBUILD ENV and ONBUILD ARG are stored in the image too.
_instructions(kind) := {cmd.Value |
    some cmd in input
    cmd.Cmd == kind
} | {cmd.Value |
    some cmd in input
    cmd.Cmd == "onbuild"
    lower(cmd.SubCmd) == kind
}

# ── Dockerfile ENV ────────────────────────────────────────────────────────────
# conftest Dockerfile parser: Value holds one (KEY, VALUE, separator) triple per
# variable, so "ENV A=1 B=2" gives ["A", "1", "=", "B", "2", "="].
deny contains msg if {
    some values in _instructions("env")
    some i, key in values
    i % 3 == 0
    val := values[i + 1]
    _is_secret_key(key)
    _is_literal_value(_unquoted(val))
    msg := sprintf(
        "NO-BAKED-SECRETS: Dockerfile ENV — secret-like key '%s' has a literal value — inject from a secrets manager at runtime",
        [key],
    )
}

# ── Dockerfile ARG ────────────────────────────────────────────────────────────
# ARG KEY=default → Value = ["KEY=DEFAULT"]
_dockerfile_arg_pairs contains pair if {
    some values in _instructions("arg")
    some entry in values
    contains(entry, "=")
    parts := split(entry, "=")
    pair := {"key": parts[0], "value": concat("=", array.slice(parts, 1, count(parts)))}
}

deny contains msg if {
    some pair in _dockerfile_arg_pairs
    _is_secret_key(pair.key)
    _is_literal_value(_unquoted(pair.value))
    msg := sprintf(
        "NO-BAKED-SECRETS: Dockerfile ARG — secret-like key '%s' has a literal value — inject from a secrets manager at runtime",
        [pair.key],
    )
}

# ── Kubernetes ───────────────────────────────────────────────────────────────
# c.env[_].name matches pattern AND c.env[_].value (not valueFrom) is a literal.
deny contains msg if {
    some c in helpers.containers
    some env_var in c.env
    _is_secret_key(env_var.name)
    value := sprintf("%v", [env_var.value])
    env_var.value != null
    value != ""
    not _is_placeholder(value)
    not _is_k8s_reference(value)
    msg := sprintf(
        "NO-BAKED-SECRETS: K8s container '%s' env var '%s' has a literal value — use secretKeyRef instead",
        [helpers.container_name(c), env_var.name],
    )
}

# A Secret manifest kept in the repository is a baked secret.
deny contains msg if {
    input.kind == "Secret"
    some field in {"data", "stringData"}
    some key, value in input[field]
    value != null
    _is_literal_value(sprintf("%v", [value]))
    msg := sprintf(
        "NO-BAKED-SECRETS: K8s Secret '%v' %s key '%s' has a literal value — keep it out of the repository",
        [helpers.object_name, field, key],
    )
}

# ── docker-compose ────────────────────────────────────────────────────────────
# environment can be a list ["KEY=VALUE"] or an object {KEY: VALUE}.
# Handle list form:
deny contains msg if {
    input.services
    some svc_name, svc in input.services
    is_array(svc.environment)
    some entry in svc.environment
    contains(entry, "=")
    parts := split(entry, "=")
    key := parts[0]
    val := concat("=", array.slice(parts, 1, count(parts)))
    _is_secret_key(key)
    _is_literal_value(val)
    msg := sprintf(
        "NO-BAKED-SECRETS: compose service '%s' env var '%s' has a literal value — inject from a secrets manager",
        [svc_name, key],
    )
}

# Handle object form; a null value passes the variable through from the host.
deny contains msg if {
    input.services
    some svc_name, svc in input.services
    is_object(svc.environment)
    some key, val in svc.environment
    _is_secret_key(key)
    val != null
    _is_literal_value(sprintf("%v", [val]))
    msg := sprintf(
        "NO-BAKED-SECRETS: compose service '%s' env var '%s' has a literal value — inject from a secrets manager",
        [svc_name, key],
    )
}
