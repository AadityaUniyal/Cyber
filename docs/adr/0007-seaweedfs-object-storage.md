# ADR 0007 · SeaweedFS instead of MinIO for local object storage

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

The architecture planned MinIO as the local S3-compatible store for package artifacts.
While building M1, the `minio/minio` image on Docker Hub could no longer be pulled
anonymously ("requested access to the resource is denied"). MinIO changed how it
distributes its community edition in 2025 (verify the exact announcement before citing it).
Pinning an old, unmaintained image would be a poor choice for a security project.

## Decision

Use SeaweedFS (`chrislusf/seaweedfs`, Apache-2.0) with its built-in S3 gateway on port
8333 for local development. Credentials are configured in `infra/seaweedfs/s3.json`, so
anonymous access is refused. Application code only talks to the S3 API through settings
(`PACKSENTINEL_S3_*`), so a deployment can use any S3-compatible service instead.

## Alternatives considered

- **Pinned old MinIO image:** works today, but gets no security updates.
- **Garage:** lightweight and S3-compatible, but needs more setup (cluster layout).
- **LocalStack:** emulates many AWS services; heavier than needed for one bucket.

## Consequences

- The SeaweedFS image is larger (~1 GB on disk) than MinIO's.
- Only the S3 subset we use (put, get, head, list) must be compatible. Integration tests
  in M2 run against SeaweedFS to confirm this.
