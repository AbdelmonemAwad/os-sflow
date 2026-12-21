# Security

## Reporting a vulnerability

**Not in a public issue, please.** Report it privately through GitHub -
[**Report a vulnerability**](https://github.com/AbdelmonemAwad/os-sflow/security/advisories/new),
on the Security tab - where it stays between you and the project, and the fix can be prepared before anything is
public. Without a GitHub account, write to **security@npuforge.org**. Either way, include:

- what is affected - its page and what it configures;
- the appliance, the version you installed, and the OPNsense version;
- how to reproduce it, and what you saw.

This is one person's project, worked on in the evenings: expect an answer within days, not hours.
A fix is made in a pull request and the reporter credited in it, unless they ask not to be.

## What is supported

The newest version on `main`, and the newest release where there are releases. Fixes go there,
with no backports.

## Worth knowing before you report

- The agent sending anything to an address that is not one of the collectors set, putting a port in promiscuous mode, changing a rule, an interface or a setting, or the page showing other than what was sent, is a problem - report it here.
- **Never send a configuration backup.** It holds keys and passwords.
