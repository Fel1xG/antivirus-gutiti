# Security policy

Gutiti runs with administrator rights, so vulnerabilities in it matter. Thank you for reporting them responsibly.

## Reporting a vulnerability

Please **do not open a public issue**. Instead, use GitHub's private reporting:
**[Report a vulnerability](https://github.com/Fel1xG/antivirus-gutiti/security/advisories/new)** (Security tab → *Report a vulnerability*).

Include:

- what an attacker could do (for example, a standard user gaining admin rights, disabling protection, or abusing quarantine/restore);
- the steps to reproduce it;
- the Gutiti version (shown under *Acerca de*) and your Windows version.

You will get an answer as soon as possible. Once a fix is released, you will be credited unless you prefer to stay anonymous.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope: the Gutiti executable, its installer and uninstaller logic, quarantine and restore, settings storage, the inter-process signals, and the definitions loading.

Out of scope: detections that are missed or false positives (please open a normal issue), and vulnerabilities in Microsoft Defender or Windows itself (report those to Microsoft).
