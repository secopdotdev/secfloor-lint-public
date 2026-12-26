# helpers.rego — shared Dockerfile stage and K8s pod-spec resolvers
#
# All K8s rules MUST use this helper instead of input.spec.containers[_] directly.
# Referencing input.spec.containers[_] directly silently skips Deployments,
# StatefulSets, and all other workload controllers — the most dangerous false-negative.
#
# A pod spec is looked for at every path below, whatever the kind, so custom
# resources that embed a pod template are checked like a Deployment:
#   spec                                  Pod
#   spec.template.spec                    Deployment, StatefulSet, DaemonSet, ReplicaSet,
#                                         ReplicationController, Job
#   spec.jobTemplate.spec.template.spec   CronJob
#   template.spec                         PodTemplate

package secfloor.helpers

import rego.v1

_workload_paths := {
    "Pod": ["spec"],
    "Deployment": ["spec", "template", "spec"],
    "StatefulSet": ["spec", "template", "spec"],
    "DaemonSet": ["spec", "template", "spec"],
    "ReplicaSet": ["spec", "template", "spec"],
    "ReplicationController": ["spec", "template", "spec"],
    "Job": ["spec", "template", "spec"],
    "CronJob": ["spec", "jobTemplate", "spec", "template", "spec"],
    "PodTemplate": ["template", "spec"],
}

_container_fields := {"containers", "initContainers", "ephemeralContainers"}

# A kind that must have containers.
is_workload if {
    is_object(input)
    _workload_paths[input.kind]
}

pod_specs contains ps if {
    is_object(input)
    input.kind
    some path in _workload_paths
    ps := object.get(input, path, null)
    is_object(ps)
    some field in _container_fields
    ps[field]
}

# A known workload has a pod spec even when it is empty or missing.
pod_specs contains ps if {
    is_workload
    ps := object.get(input, _workload_paths[input.kind], {})
    is_object(ps)
}

# Every container of every pod spec, including init and ephemeral containers:
# they run in the pod and need the same floor. Each entry is [pod spec, container].
pod_containers contains [ps, c] if {
    some ps in pod_specs
    some field in _container_fields
    some c in ps[field]
}

containers contains c if {
    some pair in pod_containers
    c := pair[1]
}

# The securityContext of a pod spec or container; {} when unset or null.
context(x) := x.securityContext if {
    is_object(x.securityContext)
} else := {}

container_name(c) := object.get(c, "name", "<unnamed>")

object_name := name if {
    name := input.metadata.name
    name != null
} else := name if {
    name := input.metadata.generateName
    name != null
} else := "<unnamed>"

# Capabilities the restricted Pod Security Standard lets a container add back.
only_net_bind_service(add, allowed) if {
    is_array(add)
    every capability in add {
        is_string(capability)
        upper(capability) in allowed
    }
}

# Names given to Dockerfile stages with "FROM <image> AS <name>".
stage_aliases contains {"name": lower(cmd.Value[2]), "stage": cmd.Stage} if {
    some cmd in input
    cmd.Cmd == "from"
    count(cmd.Value) == 3
}

# A FROM that names an earlier stage builds on that stage; it pulls no image.
is_stage_ref(cmd) if {
    some alias in stage_aliases
    alias.name == lower(cmd.Value[0])
    alias.stage < cmd.Stage
}
