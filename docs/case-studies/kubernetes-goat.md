# Kubernetes Goat: policy review

[Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) is a deliberately vulnerable Kubernetes environment for training. Its manifests are meant to contain weaknesses, which makes it a reasonable input for checking what the `linux-policy` profile reports and what it leaves out.

- Target commit: `723a0db478f050d173d23b4ce5044b65bce0bdd0` (committed 2026-04-17), shallow clone
- Run date: 2026-12-06, toolkit revision `db45dbf`, Windows 11, Python 3.13.15
- Back to the [index](README.md)

## What was run

```sh
git clone --depth 1 https://github.com/madhuakula/kubernetes-goat.git
git -C kubernetes-goat rev-parse HEAD

# one JSON file per YAML document, see the script in README.md
python yaml2json.py kubernetes-goat goat-json

# from the toolkit checkout, once per converted document
python -m open_security_agent review /abs/path/goat-json/scenarios__system-monitor__deployment__1.json --profile linux-policy
```

The conversion found 29 YAML files. Five are Helm templates that are not valid YAML before rendering (`scenarios/metadata-db/templates/*.yaml` and `infrastructure/helm-tiller/pwnchart/templates/clusterrolebinding.yaml`). The other 24 files hold 42 documents, and `review` was run on all 42.

| Outcome | Documents | Detail |
| --- | --- | --- |
| Reviewed | 14 | 9 Deployment, 4 Job, 1 DaemonSet, 17 containers in total |
| Rejected: `Unsupported Kubernetes kind or apiVersion` | 23 | 10 Service, 3 Secret, 2 Namespace, 2 ServiceAccount, and one each of Role, RoleBinding, ClusterRole, ClusterRoleBinding, Kyverno ClusterPolicy, kind Cluster |
| Rejected: `Expected a Kubernetes kind` | 5 | Chart.yaml, values.yaml and a registry config, which are not Kubernetes resources |

## Results by rule

285 observations: 89 `review`, 196 `pass`, 0 `unresolved`.

| Rule | Checks | Review | Pass |
| --- | --- | --- | --- |
| K01 privileged | 17 | 6 | 11 |
| K02 allowPrivilegeEscalation | 17 | 17 | 0 |
| K03 runAsNonRoot | 17 | 17 | 0 |
| K04 hostNetwork | 14 | 1 | 13 |
| K05 hostPID | 14 | 4 | 10 |
| K06 hostIPC | 14 | 2 | 12 |
| K07 volume types | 14 | 6 | 8 |
| K08 seccompProfile | 17 | 17 | 0 |
| K09 runAsUser | 17 | 2 | 15 |
| K10 capabilities | 17 | 17 | 0 |
| K11 procMount | 17 | 0 | 17 |
| K12 hostPort | 17 | 0 | 17 |
| K13 AppArmor | 31 | 0 | 31 |
| K14 SELinux | 31 | 0 | 31 |
| K15 probe and lifecycle host | 17 | 0 | 17 |
| K16 sysctls | 14 | 0 | 14 |

66 of the 89 review rows are fields that are simply absent (16 of K02, 17 of K03, 17 of K08, 16 of K10). The profile treats an absent hardening field as `review`. The other 23 rows are explicit risky declarations: K01 6, K02 1, K04 1, K05 4, K06 2, K07 6, K09 2, K10 1.

## Results by workload

| Source file | Workload | Checks | Review | Rules in review |
| --- | --- | --- | --- | --- |
| `scenarios/docker-bench-security/deployment.yaml` | DaemonSet `docker-bench-security` | 29 | 16 | K01 K02 K03 K04 K05 K06 K07 K08 K09 K10 |
| `scenarios/health-check/deployment.yaml` | Deployment `health-check-deployment` | 29 | 11 | K01 K02 K03 K07 K08 K10 |
| `scenarios/system-monitor/deployment.yaml` | Deployment `system-monitor-deployment` | 18 | 8 | K01 K02 K03 K05 K06 K07 K08 K10 |
| `scenarios/health-check/deployment-simple-alternative.yaml` | Deployment `health-check-deployment-simple` | 18 | 6 | K01 K02 K03 K07 K08 K10 |
| `scenarios/kube-bench-security/master-job.yaml` | Job `kube-bench-master` | 18 | 6 | K02 K03 K05 K07 K08 K10 |
| `scenarios/kube-bench-security/node-job.yaml` | Job `kube-bench-node` | 18 | 6 | K02 K03 K05 K07 K08 K10 |
| `scenarios/internal-proxy/deployment.yaml` | Deployment `internal-proxy-deployment` (2 containers) | 29 | 8 | K02 K03 K08 K10 |
| 7 other files | `batch-check-job`, `build-code-deployment`, `cache-store-deployment`, `hidden-in-layers`, `hunger-check-deployment`, `kubernetes-goat-home-deployment`, `poor-registry-deployment` | 18 each | 4 each | K02 K03 K08 K10 |

## Confirmed examples

Each of these was checked by opening the YAML file at the pinned commit.

1. `scenarios/system-monitor/deployment.yaml`: lines 25 and 26 set `hostPID: true` and `hostIPC: true`, lines 29 to 31 mount `hostPath: /` and lines 40 and 41 set `allowPrivilegeEscalation: true` and `privileged: true`. The report has K05, K06, K07, K01 and K02 in review at the matching pointers, for example `/spec/template/spec/containers/0/securityContext/privileged` with `observed: true`. Line 27 is a commented-out `hostNetwork: true`, and K04 is correctly `pass`.
2. `scenarios/docker-bench-security/deployment.yaml`: lines 27 to 29 set `hostPID`, `hostIPC` and `hostNetwork` to true, line 31 sets pod-level `runAsUser: 0`, both the init container and the main container set `privileged: true` (lines 56 and 70), and the volumes are all `hostPath`, including `/` and `/var/run/docker.sock`. The report has K04, K05, K06, K07 once, and K01 and K09 once per container.
3. `scenarios/health-check/deployment.yaml`: the init container (line 52) and the app container (line 64) are both privileged, and the `host-root` volume is `hostPath: /`. The report has K01 for `initContainers/detect-runtime-socket` and for `containers/health-check`, which shows that init containers are evaluated.
4. `scenarios/kube-bench-security/node-job.yaml` and `master-job.yaml`: line 9 sets `hostPID: true` and every volume is a `hostPath` (for example `/var/lib/etcd` and `/etc/kubernetes`). The report has K05 and K07 for both Jobs.
5. `scenarios/health-check/deployment-simple-alternative.yaml`: line 30 sets `privileged: true` and three `hostPath` volumes point at container runtime sockets (lines 47 to 60). The report has K01 and K07.

## What the tool got wrong or could not see

- **YAML input.** `python -m open_security_agent review scenarios/system-monitor/deployment.yaml --profile linux-policy` exits 1 with `Expecting value: line 1 column 1 (char 0)`. That is a raw JSON decoder message and does not tell the user that YAML has to be converted first. Every manifest in this target is YAML, and most files hold several documents, so nothing can be reviewed without the conversion step.
- **Non-workload kinds.** 23 documents were rejected. That hides the weaknesses the project is best known for: `scenarios/insecure-rbac/setup.yaml` binds a ServiceAccount to `cluster-admin`, `scenarios/hunger-check/deployment.yaml` defines a Role with `resources: ["*"]` and two base64 Secrets in the manifest, and `scenarios/internal-proxy/deployment.yaml` exposes a `NodePort` Service. None of this is in scope for the profile, and the tool says so only through the rejection message.
- **Helm templates.** The `metadata-db` scenario is a chart. Its templates were not reviewed at all.
- **Signal in the simple scenarios.** Eight of the 14 workloads report only K02, K03, K08 and K10, all from absent fields. The same four rows would appear for any default manifest, so they do not distinguish these scenarios. The intended weaknesses there (for example the commented-out resource limits in `hunger-check`) are outside what a securityContext check can see.
- **`observed` is null for K07 to K16.** For `docker-bench-security` the K09 row points at `/spec/template/spec/securityContext/runAsUser` but shows `observed: null` although the file says `0`. The reader has to open the file to see the value.
- **K07 pointer.** The row points at `/spec/template/spec/volumes` without an index. `docker-bench-security` declares ten `hostPath` volumes and the report has one row for all of them.
- **Not checked by this profile.** Mutable image tags (`busybox:latest`, `aquasec/kube-bench:latest`), resource limits, `readOnlyRootFilesystem`, service account token mounting and the specific risk of mounting a container runtime socket.

No false positives were found among the 23 explicit rows. Each matches a declaration in the file.

## Timing

42 `review` invocations took 7.2 seconds in total. The 14 successful reviews averaged 0.17 seconds each, almost all of it Python start-up. The YAML conversion took about 0.2 seconds.

## Re-run with 0.7.0

The limits listed above were worked on in later releases. The numbers from the same commit with release 0.7.0 are in [the summary](README.md#re-run-with-070).
