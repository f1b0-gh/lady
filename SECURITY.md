# Reporting a security issue

Keep vulnerability details private. If GitHub offers **Report a vulnerability**
on [Lady's Security page](https://github.com/f1b0-gh/lady/security), use that form.
Otherwise, [open an issue](https://github.com/f1b0-gh/lady/issues/new) asking a
maintainer for a private reporting channel. Give it the title “Private security
contact requested” and leave out all technical details.

Once you have a private channel, include the component, package version or
commit, expected behavior, observed impact and a minimal reproduction with
synthetic inputs. For sandbox reports, include the OpenShell version, compute
driver and network profile. For publication reports, identify the step and
whether the remote branch changed.

Remove credentials, private source, account identifiers and signing material.
Avoid sharing whole state directories, configuration files or logs. A small
redacted example is usually enough to begin investigation.
