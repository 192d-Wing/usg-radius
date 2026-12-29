#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
test "$#" -eq 1
gh attestation verify "$1" \
    --repo "$GITHUB_REPOSITORY" \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/iron-bank-staging.yml" \
    --source-ref "$GITHUB_REF" \
    --source-digest "$GITHUB_SHA" \
    --signer-digest "$GITHUB_SHA" \
    --deny-self-hosted-runners
