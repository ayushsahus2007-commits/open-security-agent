# Online Boutique: review and manifest retest

[microservices-demo](https://github.com/GoogleCloudPlatform/microservices-demo) (Online Boutique) is Google's official demo application. It is not deliberately vulnerable. Its manifests are already hardened, which makes it a useful contrast to [Kubernetes Goat](kubernetes-goat.md) and a clean base for a before and after retest.

- Target commit: `c7cb6d5bfd6ea3aed768634ebbcb98cb7a523712` (committed 2026-10-27), shallow clone
- Run date: 2026-12-06, toolkit revision `db45dbf`, Windows 11, Python 3.13.15
- Back to the [index](README.md)

## What was run

```sh
git clone --depth 1 https://github.com/GoogleCloudPlatform/microservices-demo.git
git -C microservices-demo rev-parse HEAD

# one JSON file per YAML document, see the script in README.md
python yaml2json.py microservices-demo msd-json

# from the toolkit checkout, once per converted document
python -m open_security_agent review /abs/path/msd-json/release__kubernetes-manifests__18.json --profile linux-policy

# before and after copies of one manifest, relative to a scope directory
python -m open_security_agent retest-manifests before/frontend.json after/frontend.json --scope /abs/path/retest
```

The conversion found 13 Helm templates under `helm-chart/templates/` that are not valid YAML before rendering. The remaining files hold 168 documents, and `review` was run on all of them.

| Outcome | Documents | Detail |
| --- | --- | --- |
| Reviewed | 38 | Deployments from `release/kubernetes-manifests.yaml` (12), `kubernetes-manifests/` (12), `kustomize/base/` (12) and two kustomize components. 42 containers in total. |
| Rejected: `Unsupported Kubernetes kind or apiVersion` | 124 | 38 Service, 34 ServiceAccount, 15 kustomize Component, 13 NetworkPolicy, 6 Kustomization, 6 ServiceEntry, 4 VirtualService, 3 Gateway, 2 HTTPRoute, 2 Config, 1 ConfigMap |
| Rejected: `Expected a Kubernetes kind` | 5 | `helm-chart/Chart.yaml`, `helm-chart/values.yaml`, `cloudbuild.yaml` and two `.deploystack` files |
| Rejected: `Expected a JSON object` | 1 | `kustomize/components/without-loadgenerator/delete-loadgenerator.patch.yaml`, a kustomize delete patch for a Deployment with no `spec` |

The three manifest sets describe the same twelve services, so the 38 reviews are roughly three copies of one result.

## Review results by rule

728 observations: 42 `review`, 686 `pass`, 0 `unresolved`.

| Rule | Checks | Review | Pass |
| --- | --- | --- | --- |
| K01 privileged | 42 | 0 | 42 |
| K02 allowPrivilegeEscalation | 42 | 0 | 42 |
| K03 runAsNonRoot | 42 | 0 | 42 |
| K04 hostNetwork | 38 | 0 | 38 |
| K05 hostPID | 38 | 0 | 38 |
| K06 hostIPC | 38 | 0 | 38 |
| K07 volume types | 38 | 0 | 38 |
| K08 seccompProfile | 42 | 42 | 0 |
| K09 runAsUser | 42 | 0 | 42 |
| K10 capabilities | 42 | 0 | 42 |
| K11 procMount | 42 | 0 | 42 |
| K12 hostPort | 42 | 0 | 42 |
| K13 AppArmor | 80 | 0 | 80 |
| K14 SELinux | 80 | 0 | 80 |
| K15 probe and lifecycle host | 42 | 0 | 42 |
| K16 sysctls | 38 | 0 | 38 |

Every container has exactly one row in review, K08, because none of the static manifests declares a `seccompProfile`.

## Confirmed examples

1. `kubernetes-manifests/frontend.yaml`, lines 33 to 46: the pod sets `runAsNonRoot: true` and `runAsUser: 1000`, and the container sets `allowPrivilegeEscalation: false`, `privileged: false` and `capabilities.drop: [ALL]`. The report has K01, K02, K03, K09 and K10 as `pass`. K03 points at the pod-level field (`/spec/template/spec/securityContext/runAsNonRoot`), which shows the inheritance from pod to container.
2. `release/kubernetes-manifests.yaml`: a search for `seccomp` across every `.yaml` file in the repository finds it only in `helm-chart/templates/`, where it is guarded by `.Values.seccompProfile.enable`. The K08 rows on the static manifests are therefore accurate as a statement about those files.
3. `release/kubernetes-manifests.yaml`, Deployment `loadgenerator`: it has an init container (`busybox`) and an app container, and the report has 29 checks with K08 once per container.
4. `kustomize/components/without-loadgenerator/delete-loadgenerator.patch.yaml`: the file ends with `$patch: delete` and has no `spec`. The rejection is correct, although `Expected a JSON object` does not say which field was expected.

## Before and after retest

The `before` file is the unmodified converted `frontend` Deployment from `release/kubernetes-manifests.yaml` (document 18). The `after` file is a copy written for this study with one change, a pod-level seccomp profile:

```diff
           "runAsNonRoot": true,
-          "runAsUser": 1000
+          "runAsUser": 1000,
+          "seccompProfile": {
+            "type": "RuntimeDefault"
+          }
```

`retest-manifests` output, summarized:

| Field | Value |
| --- | --- |
| `resource` | `default/Deployment/frontend` |
| `before_sha256` | `96ae4b2094885dbb6b14e8e8e6bec5d2f2d5be67433aa80b27718d9ece34a2ce` |
| `after_sha256` | `16e67dc110ef98910cb85b8467b6ae9e51148b0cdaaf3d5eba6dce8e085887ec` |
| `checks_executed` | 18 before, 18 after |
| `corrected-declaration` | 1 |
| `unchanged` | 17 (all `pass` on both sides) |

The single transition:

| Observation ID | Before | After | Outcome |
| --- | --- | --- | --- |
| `default/Deployment/frontend/containers/server/K08` | review | pass | corrected-declaration |

K08 is the only rule ID that flips. The other 15 rule IDs were already `pass` and stay `pass`. This is a small result, and it is the honest one: the demo's manifests leave only this one declaration open under the profile.

As a control, a second copy with `"seccompProfile": {"type": "Unconfined"}` was retested against the same `before` file. K08 stayed `review` with outcome `unchanged`, so the rule checks the value and not only the presence of the field.

## What the tool got wrong or could not see

- **YAML input.** `python -m open_security_agent retest-manifests frontend.yaml frontend.yaml --scope kubernetes-manifests` exits 1 with `Expecting value: line 1 column 1 (char 0)`. As with `review`, the message does not mention YAML.
- **Path handling.** `retest-manifests` with absolute paths exits 1 with `Use a relative path inside the declared input root`. `review` accepts an absolute path and has no `--scope`. The two commands take paths differently.
- **`kind: List`.** Wrapping the Deployment in a `v1` `List` is rejected with `Unsupported Kubernetes kind or apiVersion`.
- **Helm chart.** The chart is the only place where seccomp is configured, and the tool cannot read it. A user who deploys with Helm and `seccompProfile.enable` gets a different result from the one shown here. Rendering the chart first would be needed, and that was not done because it would mean running a tool against target content beyond reading files.
- **Skaffold placeholders.** `kubernetes-manifests/*.yaml` uses image names such as `image: frontend` that Skaffold replaces at build time. The tool reviews them as written and has no check on images.
- **`observed` is null for K07 to K16.** The K09 row shows `observed: null` although the file declares `runAsUser: 1000`, and the K08 row shows `null` both when the field is absent and when it is `RuntimeDefault`.
- **Not checked by this profile.** `redis:alpine` and the `v0.10.7` service images are referenced by tag and not by digest, the 13 NetworkPolicy documents in `kustomize/components/network-policies/` were rejected as unsupported, and `readOnlyRootFilesystem` (declared 13 times in the release file) is not a rule.

No false positives were found. The 42 K08 rows match the files.

## Timing

168 `review` invocations took 25.1 seconds in total. The 38 successful reviews averaged 0.14 seconds each. One `retest-manifests` run took 0.38 seconds. The YAML conversion took about 0.4 seconds.

## Re-run with 0.7.0

The limits listed above were worked on in later releases. The numbers from the same commit with release 0.7.0 are in [the summary](README.md#re-run-with-070).
