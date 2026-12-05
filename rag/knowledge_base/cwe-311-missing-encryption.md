---
title: Missing Encryption of Sensitive Data
cwe: CWE-311
owasp: A02:2021 - Cryptographic Failures ; A05:2021 - Security Misconfiguration
source: https://cwe.mitre.org/data/definitions/311.html ; https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

## What it is
Data stores defined in infrastructure-as-code, such as relational databases, storage buckets, volumes or queues, are created without encryption at rest, or services accept unencrypted connections. In Terraform this typically appears as storage_encrypted = false on a database instance or a bucket without a server-side encryption configuration.

## Why it is dangerous
Without encryption at rest, anyone who obtains the underlying storage, snapshots or backups can read the data directly, and the organisation may violate regulatory requirements for personal or financial information. Encryption usually cannot be enabled on an existing database instance in place, so a misconfiguration that reaches production is expensive to correct later.

## CWE and OWASP mapping
CWE-311 is "Missing Encryption of Sensitive Data". It maps to OWASP Top 10 2021 A02 Cryptographic Failures, and when the cause is an insecure configuration default it is also an instance of A05 Security Misconfiguration.

## Secure coding practice
Enable encryption at rest for every data store (for example storage_encrypted = true on aws_db_instance, server-side encryption on buckets), preferably with customer-managed KMS keys and key rotation. Require TLS for connections to databases and services. Enforce these settings with IaC policy checks in CI so unencrypted resources cannot be merged, and plan a migration (snapshot, encrypted copy, restore) for existing unencrypted resources.
