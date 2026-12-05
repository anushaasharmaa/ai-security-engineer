---
title: Vulnerable and Outdated Components
cwe: CWE-1395
owasp: A06:2021 - Vulnerable and Outdated Components
source: https://cwe.mitre.org/data/definitions/1395.html ; https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

## What it is
An application depends on a third-party library, framework or operating-system package whose installed version has a publicly known vulnerability, usually identified by a CVE. Dependency scanners such as Trivy compare the versions pinned in manifests (requirements.txt, package-lock.json, go.sum) or installed in a container image against vulnerability databases. The weakness is not in the application's own code but in code it ships and executes.

## Why it is dangerous
Known vulnerabilities come with public advisories and often public exploit code, so they are among the first things attackers try. The impact is whatever the library flaw allows: information disclosure, authentication bypass, denial of service or remote code execution, all running with the application's privileges. Transitive dependencies and old base images widen the attack surface without anyone noticing.

## CWE and OWASP mapping
CWE-1395 is "Dependency on Vulnerable Third-Party Component". It corresponds to OWASP Top 10 2021 category A06 Vulnerable and Outdated Components (formerly "Using Components with Known Vulnerabilities"). Each CVE also has its own CWE describing the bug inside the library, for example CWE-20 improper input validation or CWE-200 information exposure.

## Secure coding practice
Upgrade the affected package to a version that contains the fix (the scanner's "fixed version"), preferring the smallest upgrade that resolves every known CVE for that package, then run the test suite to confirm compatibility. Pin exact versions and commit lock files so builds are reproducible. Scan dependencies and container images on every build, remove unused packages, rebuild images on patched base images, and subscribe to security advisories for critical components. When no fix exists, document the risk and apply a compensating control.
