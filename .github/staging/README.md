# Private Iron Bank staging

The manual [staging workflow](../workflows/iron-bank-staging.yml) builds and attests native Linux AMD64 and ARM64 OCI archives for the RADIUS server and UI, then assembles and attests a two-platform archive for each component. It stores artifacts and attestations in the approved private GitHub run. Artifact retention is seven days. The workflow has no registry write or release permissions.

## Before dispatch

An organization administrator prepares a dedicated, private, organization-owned GitHub Enterprise Cloud repository on github.com. Approve GitHub-hosted runners and the organization's GitHub Actions OIDC identity with GitHub's private Sigstore instance as the signing policy for staging. If policy requires a company-managed key or different signer, arrange that integration and update the verification policy before dispatch. Private repositories need Enterprise Cloud for GitHub artifact attestations. [GitHub attestation requirements](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) · [Private signing and trust](https://docs.github.com/en/actions/concepts/security/artifact-attestations)

1. Disable other workflows that could publish, deploy or expose staging artifacts, including when importing the candidate. Restrict repository access, reuse and visibility changes to authorized staff. Make this manual workflow available on the default branch and at the approved candidate commit.
2. Protect the staging branch with independent review of both candidate source and workflow changes. Configure the `iron-bank-staging` environment to allow only that branch and require release-owner approval with self-approval disabled. The owner reviews the SHA, inputs and runner policy before granting access. The environment controls must be configured in GitHub.
3. Set these repository variables for the preflight job.

   | Variable | Required value |
   | --- | --- |
   | `USG_RADIUS_STAGING_REPO` | Exact organization and private repository slug |
   | `USG_RADIUS_STAGING_REF` | Exact protected branch ref, for example `refs/heads/staging-candidate` |

4. Set the following in the protected environment, using owner-approved OCI index digests with both Linux platforms. Approve the image versions and builder platforms as well as the digests. The Iron Bank image provides the runtime. The upstream Rust and Node images provide build tools.

   | Name | Required value |
   | --- | --- |
   | `IRON_BANK_ALPINE` | `registry1.dso.mil/ironbank/opensource/alpinelinux/alpine@sha256:<approved digest>` |
   | `STAGING_RUST_IMAGE` | `docker.io/library/rust@sha256:<approved Rust 1.94 Alpine index digest>` |
   | `STAGING_NODE_IMAGE` | `docker.io/library/node@sha256:<approved Node 22 Alpine index digest>` |
   | `REPO1_USER`, `REPO1` | Environment secrets for an Iron Bank pull-only robot |

5. Freeze the reviewed candidate and workflow together on the staging branch. Record the comparison to the previously reviewed source and the exact Git SHA. Select that branch when manually dispatching, and pass its full SHA as `candidate_sha`. The first job checks that the event SHA and protected ref match the request before the build jobs request protected environment access. Any change on the selected branch requires a fresh dispatch with the new SHA.

## Evidence collection

- Record repository, workflow path, run URL and attempt, candidate SHA and source ref, runner versions, approved image index and resolved platform digests. Review the native BuildKit provenance and approved input digests.
- Collect the four native OCI archives and the `iron-bank-multiarch` bundle while the run artifacts are available. Keep them in approved evidence storage with narrow access. The two JSON inventory files identify the merged OCI indexes, the native image manifests and exact archive hashes. Sign-off evidence should retain the private attestation bundles and associated trust policy through the required retention period.
- Independently verify every OCI archive and both JSON files before promotion using the expected repository, workflow, ref and SHA. For a verified native archive the signed subject is that archive. A merged archive is the subject of an assembly job and can be traced through its signed inventory to the separately attested native builds.

  ```bash
  gh attestation verify "$artifact" --repo "$approved_repo" \
    --signer-workflow "$approved_repo/.github/workflows/iron-bank-staging.yml" \
    --source-ref "$approved_ref" --source-digest "$approved_sha" \
    --signer-digest "$approved_sha" --deny-self-hosted-runners
  ```

- Stage both architectures in an approved runtime and run the acceptance and defensive checks for the actual deployment profile. Collect current scanning and SBOM evidence, Iron Bank approval and the deployment assessment record. The build requires locked Cargo and npm dependency resolution and digest-bound base images. Alpine package installation and hosted toolchain updates can still affect reproducibility.
- E-01 also covers any standalone binaries or archives that will ship. This workflow produces OCI archives. Record the exact scope of the release and require separate verified build provenance for any other shipping artifacts.
