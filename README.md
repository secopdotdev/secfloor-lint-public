# secfloor-lint

A small linter that holds Dockerfiles, Kubernetes manifests and Compose files to a fixed
security floor. The rules are Rego policies evaluated by
[conftest](https://www.conftest.dev/); the Python CLI finds the files, runs conftest and
reports the results as text or SARIF 2.1.0.

## Rules

| Rule | Dockerfile | Kubernetes | Compose |
|---|---|---|---|
| Non-root user | `USER` in the final stage, or in a stage it builds on | `runAsNonRoot: true`, `runAsUser` above 0 if set | `user` set and not root |
| Images pinned by digest | every `FROM` that pulls an image | every container image | every `image` |
| All capabilities dropped | not expressible | `capabilities.drop: [ALL]` | `cap_drop: [ALL]`, no other `cap_add`, not `privileged` |
| Read-only root filesystem | not expressible | `readOnlyRootFilesystem: true` | `read_only: true` |
| Restricted Pod Security (subset) | not applicable | see below | not applicable |
| Default-deny NetworkPolicy | not applicable | one per namespace that has workloads | not applicable |
| No literal secrets | `ENV`, `ARG` | container `env`, `Secret` objects | `environment` |

A user, image or setting has to be readable from the file itself. `USER ${APP_UID}`,
`user: "${UID:-1000}"` or an image ending in anything but `@sha256:` and 64 hex digits
is reported, because the value that will be used is not known.

Kubernetes checks cover every object with a pod spec at `spec`, `spec.template.spec`,
`spec.jobTemplate.spec.template.spec` or `template.spec`: Pod, Deployment, StatefulSet,
DaemonSet, ReplicaSet, ReplicationController, Job, CronJob, PodTemplate and custom kinds
that embed a pod spec there, including init and ephemeral containers. The items of
`List` objects are checked one by one.

The restricted Pod Security checks require pod-level `runAsNonRoot: true` and a
`RuntimeDefault` or `Localhost` seccomp profile that no container overrides,
`allowPrivilegeEscalation: false`, all capabilities dropped with nothing but
`NET_BIND_SERVICE` added back, and no `privileged`, `hostPID`, `hostIPC` or
`hostNetwork`.

A default-deny NetworkPolicy is a `networking.k8s.io/v1` policy that selects every pod,
lists `Ingress` and `Egress` and has no rules. Allow traffic with further policies; one
that selects every pod and has a rule open to all addresses on all ports is reported.

## Requirements

- Python 3.13
- [uv](https://docs.astral.sh/uv/)
- `conftest` on `PATH`. The tool is written for release
  [0.68.2](https://github.com/open-policy-agent/conftest/releases/tag/v0.68.2) and does
  not check the version it finds.

## Install

Install conftest (Linux x86_64 shown; the release page has other platforms):

```sh
curl -fsSLO https://github.com/open-policy-agent/conftest/releases/download/v0.68.2/conftest_0.68.2_Linux_x86_64.tar.gz
curl -fsSLO https://github.com/open-policy-agent/conftest/releases/download/v0.68.2/checksums.txt
sha256sum -c --ignore-missing checksums.txt
tar -xzf conftest_0.68.2_Linux_x86_64.tar.gz conftest
sudo install conftest /usr/local/bin/conftest
```

Then, from a checkout of this repository:

```sh
uv tool install .
```

If conftest is not on `PATH`, set `SECFLOOR_CONFTEST_PATH` or pass `--conftest-path`.

## Usage

```sh
secfloor-lint                          # lint the current directory
secfloor-lint deploy/ Dockerfile       # lint chosen files and directories
secfloor-lint --output sarif . > results.sarif
secfloor-lint --sarif-out results.sarif .
```

Example, using a fixture from this repository:

```console
$ secfloor-lint tests/fixtures/rule5_restricted_pss/fail_k8s_privileged.yaml
secfloor-lint: 1 files checked, 2 violations found
tests/fixtures/rule5_restricted_pss/fail_k8s_privileged.yaml: RESTRICTED-PSS: Pod 'test-pod' container 'app' — securityContext.privileged must not be true
DEFAULT-DENY-NETWORKPOLICY: namespace 'default' contains workloads but no default-deny NetworkPolicy (spec.podSelector: {}, policyTypes: [Ingress, Egress], no ingress or egress rules)
```

| Exit code | Meaning |
|---|---|
| 0 | no violations, or no supported files under the given directories |
| 1 | the check could not run: something could not be read or understood, or conftest is missing or failed |
| 2 | violations found |

A usage error such as an unknown option also exits 2.

A check that cannot be completed is never a pass. These exit 1: a missing or unreadable
path, a file named on the command line that is of no supported type, a file that is not
UTF-8, YAML that does not parse, and a manifest with duplicate keys, custom tags or a
shape the rules would look past. So do the Compose features that keep content elsewhere:
`include`, `extends` from another file and `dockerfile_inline`.

Which files are picked up:

- Dockerfiles: every name starting with `Dockerfile` or `Containerfile`, or ending in
  `.dockerfile` or `.containerfile`, except `*.dockerignore`.
- Kubernetes: `.yaml`, `.yml` and `.json` files with a document that has both `apiVersion`
  and `kind`.
- Compose: names starting with `docker-compose` or `compose`, ending in `.yml` or `.yaml`.

Directories are walked in full, following links; only `.git` is skipped. Files are
judged the same whatever their names look like, and nothing in the linted tree
configures the linter: conftest runs in an empty temporary directory, so a
`conftest.toml` is ignored.

## pre-commit

With `secfloor-lint` installed as above, add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: local
    hooks:
      - id: secfloor-lint
        name: secfloor-lint
        entry: secfloor-lint
        language: system
        always_run: true
        pass_filenames: false
```

`.pre-commit-hooks.yaml` also lets pre-commit install the hook from this repository's URL
(add `language_version: python3.13` if your default Python differs).

## Tests

```sh
uv sync
uv run pytest
```

Tests that need conftest are skipped when it is not on `PATH`, so make sure it is.

## Known limits

A clean run means the files that were read meet the rules as far as this tool can tell
from their text. It is not proof that a workload is safe.

Testing

- Checked against local files only, with conftest 0.68.2. It has not been run as an
  admission controller or against a live cluster, the pre-commit hooks have not been run
  through pre-commit itself, and SARIF output has not been uploaded to any code-scanning
  service.

What is not read

- Helm and Kustomize input is not rendered. Lint rendered output.
- Compose files with other names, Kubernetes manifests with other suffixes, and
  Dockerfiles with other names (including one named by `build.dockerfile`).
- Compose files are not merged: each document is checked alone, so a partial override
  file is reported for the settings it leaves out.
- Compose `build.args` and `env_file` contents, and images used by `COPY --from=`.
- Pod specs anywhere else, for example Argo Workflows, Tekton tasks or OpenShift
  `Template` objects.

What passes although it gives access to the host

- Kubernetes: `hostPath` volumes (including `/`), `hostPort`, `procMount`, `sysctls`,
  AppArmor and SELinux options, and Windows `hostProcess`.
- Compose: `network_mode: host`, `pid: host`, `ipc: host`, `userns_mode`, `cgroup`,
  `devices`, `security_opt`, and mounted host paths such as the Docker socket.

Other gaps

- A user name other than `root` passes even if it has UID 0 in the image. A non-root
  user inherited from an external base image is not visible; declare `USER`. Only the
  final build stage is checked, not one selected with `build.target`.
- A Compose service with no `image` key is not checked for a digest.
- The NetworkPolicy rule reads `metadata.namespace` literally (unset means `default`); it
  knows nothing about Kustomize overlays or `kubectl -n`. Any qualifying policy in the
  scanned files counts, whether or not it is ever applied. It does not see a policy that
  opens everything by other means (a `matchExpressions` selector that matches every pod,
  address ranges that together cover everything), or policies of other API groups.
- Secret detection matches key names (`PASSWORD`, `TOKEN`, `AUTH`, `DB_PASS` and similar)
  with a literal value. It does not inspect values, so it gives false positives
  (`AUTH_METHOD=none`) and misses secrets under other names, or in `LABEL`, `RUN`,
  `command`, `args` or a ConfigMap.

False alarms to expect

- Every name starting with `Dockerfile` is linted, so a source file such as
  `dockerfile.go` or a `Dockerfile.md` is reported.
- A YAML file that does not parse stops the run, wherever it is, including
  `node_modules`, `.venv` or unrendered templates. So do Compose `!reset` and `!override`
  tags and a tab after `---`. There is no exclude option; pass explicit paths.

The rule set is fixed; use `--policy-dir` to run your own policies instead. They receive
one JSON document per object. A policy directory taken from the linted repository lets
that repository choose the rules.

## License

MIT, see [LICENSE](LICENSE).
