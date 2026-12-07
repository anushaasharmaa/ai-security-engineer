---
title: Container Running with Unnecessary Privileges
cwe: CWE-250
owasp: A05:2021 - Security Misconfiguration
source: https://cwe.mitre.org/data/definitions/250.html ; https://docs.docker.com/develop/develop-images/instructions/#user
---

## What it is
A Dockerfile never switches to an unprivileged account with a USER instruction, so the application process inside the container runs as root. Related Dockerfile hardening issues are using ADD (which can fetch remote URLs and unpack archives) where COPY is sufficient, and omitting a HEALTHCHECK so the orchestrator cannot detect a broken container.

## Why it is dangerous
If the application is compromised, for example through command injection or a vulnerable dependency, the attacker gets root inside the container. Root makes it far easier to modify the image's files, install tools, read mounted secrets and attempt a container escape through kernel or runtime vulnerabilities. Running as root removes a cheap layer of defence in depth.

## CWE and OWASP mapping
CWE-250 is "Execution with Unnecessary Privileges". Insecure container build defaults fall under OWASP Top 10 2021 A05 Security Misconfiguration. ADD fetching remote content relates to CWE-829, inclusion of functionality from an untrusted control sphere.

## Secure coding practice
Create a dedicated user and group in the image and add USER with that account before the CMD or ENTRYPOINT, making sure the application only needs write access to specific directories. Use COPY instead of ADD for local files. Add a HEALTHCHECK that exercises the application. Use minimal, pinned base images, and run containers with a read-only root filesystem and dropped Linux capabilities where the platform allows.
