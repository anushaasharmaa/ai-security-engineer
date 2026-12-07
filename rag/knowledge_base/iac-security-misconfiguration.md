---
title: Infrastructure-as-Code Security Misconfiguration
cwe: CWE-16
owasp: A05:2021 - Security Misconfiguration
source: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/ ; https://www.checkov.io/1.Welcome/What%20is%20Checkov.html
---

## What it is
Infrastructure-as-code files such as Terraform, CloudFormation, Kubernetes manifests and Dockerfiles describe cloud resources. A misconfiguration is a setting that is insecure or below hardening baselines: missing deletion protection, logging, monitoring or backups, disabled automatic security upgrades, missing IAM authentication, or overly broad permissions. Policy-as-code scanners such as Checkov evaluate each resource against a library of rules before deployment.

## Why it is dangerous
Misconfigurations are among the most common causes of cloud breaches and outages because they are easy to introduce and are copied between environments. Missing logging and monitoring delay the detection of attacks, missing deletion protection or backups turn mistakes or ransomware into permanent data loss, and missing automatic upgrades leave known vulnerabilities unpatched.

## CWE and OWASP mapping
CWE-16 is the CWE category for configuration weaknesses. These issues belong to OWASP Top 10 2021 A05 Security Misconfiguration, and missing logging and monitoring also relates to A09 Security Logging and Monitoring Failures.

## Secure coding practice
Treat infrastructure code like application code: review it, scan it with a policy tool in CI and fix findings before merging. Start from hardened modules with secure defaults (encryption, logging, deletion protection, automatic minor upgrades, least-privilege access). When a check does not apply, suppress it explicitly in code with a written justification rather than ignoring the report, so the exception is visible and reviewable.
