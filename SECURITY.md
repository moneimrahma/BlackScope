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

There is no published release. In scope: anything that lets BlackScope act
without permission, reach a host outside the authorized one, expose private
records, or accept altered evidence. The documented [limitations](docs/limitations.md)
are known.

## Something you noticed about an assessed organization

Do not report it here. Use only the private channel agreed with that owner.
Record the acknowledgment, discuss the fix and verify it before considering a
separately approved summary. See [Responsible use](RESPONSIBLE_USE.md).
