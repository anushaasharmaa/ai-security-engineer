---
title: Overly Permissive Network Access
cwe: CWE-284
owasp: A05:2021 - Security Misconfiguration ; A01:2021 - Broken Access Control
source: https://cwe.mitre.org/data/definitions/284.html ; https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

## What it is
Infrastructure-as-code defines network access that is wider than needed: a security group or firewall rule allows ingress from 0.0.0.0/0 to administrative ports such as SSH (22) or RDP (3389), or a managed database or storage bucket is marked publicly accessible. IaC scanners such as Checkov detect these rules before the configuration is deployed.

## Why it is dangerous
Services reachable from the whole internet are continuously scanned by automated bots. An exposed SSH port invites brute-force and credential-stuffing attacks and exploitation of server vulnerabilities; a publicly accessible database can be attacked directly, bypassing every control in the application tier. One permissive rule can turn a private component into the entry point for a breach.

## CWE and OWASP mapping
CWE-284 is "Improper Access Control". In the OWASP Top 10 2021, insecure default or overly open configuration belongs to A05 Security Misconfiguration, and the missing restriction on who may reach a resource relates to A01 Broken Access Control.

## Secure coding practice
Restrict ingress to the smallest set of source addresses that need access, for example a corporate VPN range or a bastion host security group, never 0.0.0.0/0 for administrative ports. Prefer managed access such as AWS Systems Manager Session Manager instead of open SSH. Keep databases in private subnets with publicly_accessible set to false and allow traffic only from the application's security group. Review network rules in code review and enforce them with policy checks in CI.
