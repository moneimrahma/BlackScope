# Security and disclosure

## A flaw in BlackScope

1. Open the repository's **Security** tab and choose **Report a vulnerability**.
   Only you and the repository's maintainers can see that report.
2. If the button is missing, open a public issue that says only that you need a
   private contact for a security report. Leave out what you found. The
   maintainer will arrange a channel.

Never put details in a public issue, pull request or CI log. Include the commit
(`git rev-parse HEAD`), your system, the impact and the smallest reproduction you
can make with fictional data. Do not include real credentials or anyone's records.

No response time is guaranteed.

| Version | Fixes |
| --- | --- |
| Current `main` | Yes |
| Anything older | No. Upgrade as described in [Install](docs/install.md#upgrade). |

0.6.0 is an early preview, published only on GitHub. In scope: anything that lets BlackScope act
without permission, reach a host outside the authorized one, expose private
records, or accept altered evidence. The documented [limitations](docs/limitations.md)
are known.

## Something you noticed about an assessed organization

Do not report it here. Use only the private channel agreed with that owner.
Record the acknowledgment, discuss the fix and verify it before considering a
separately approved summary.

## Responsible use

Use synthetic data or information the owner has explicitly authorized you to
review. Define scope, activities, dates, exclusions and retention in writing.
Do not infer consent from a public website, issue, hosting relationship or
referral. Stop when authorization expires, changes or is withdrawn.

Keep reports private, minimize evidence and notify the owner through a
prearranged private channel. Explain uncertainty, allow remediation and verify
the outcome. Never turn unresolved findings into public content. Obtain
separate, specific written approval before sharing any educational material.

This describes intended practice. It does not modify the Apache License 2.0.
