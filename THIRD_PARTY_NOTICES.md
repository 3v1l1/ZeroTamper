# Third-party software notices

ZeroTamper's original source code is licensed under the [MIT License](LICENSE).
Third-party software remains subject to its respective licenses.

## Python dependencies

See [requirements.txt](requirements.txt) for the pinned runtime versions and wheel hashes.

- PySide6, Qt and Shiboken: applicable LGPL/GPL or commercial
  licensing terms.
  https://doc.qt.io/qtforpython-6/
  https://www.qt.io/licensing/

## External security engines

| Component | Upstream licensing | Project |
|---|---|---|
| age | BSD-3-Clause | https://github.com/FiloSottile/age |
| OpenSSL 3.x | Apache-2.0 | https://openssl.org/ |
| ClamAV | GPLv2 | https://www.clamav.net/ |
| Lynis | GPLv3 | https://github.com/CISOfy/lynis |
| AIDE | GPLv2 | https://github.com/aide/aide |
| chkrootkit | See upstream COPYRIGHT | https://www.chkrootkit.org/ |
| mokutil | GPLv3, applicable exceptions | https://github.com/lcp/mokutil |

ZeroTamper also uses Python, GNU tar, polkit and standard Linux
system utilities under their respective licenses.

## Distribution

PySide6 is installed separately through pip. External security
engines are obtained through the operating system or independently
installed by the user.

ZeroTamper does not relicense these components.

Actual installed versions, bundled Qt modules, transitive dependencies
and applicable redistribution obligations must be reviewed before
publishing a binary or bundled distribution.

## External services

VirusTotal is an independent third-party service subject to its
own terms and privacy policy.

ZeroTamper is not affiliated with or endorsed by these projects
or their respective maintainers.

## Pinned Qt runtime

| Package | Version |
|---|---|
| PySide6-Essentials | 6.12.1 |
| Shiboken6 | 6.12.1 |

Both wheel metadata records declare:
LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only.

Bundled native Qt libraries and third-party components may
have additional applicable licensing terms.

ZeroTamper uses QtCore, QtGui and QtWidgets.
Automated tests additionally use QtTest.

Qt Addons, WebEngine, PDF and the PySide6 umbrella package
are no longer required by the tested configuration.

The installer obtains dependencies separately through pip.
Offline wheelhouses are user-supplied and are not bundled
in the ZeroTamper source checkpoint.

Before public redistribution, review applicable license
texts, copyright notices, corresponding source requirements,
library replacement rights and bundled component licenses.

Official references:
- https://doc.qt.io/qtforpython-6/licenses.html
- https://www.qt.io/development/open-source-lgpl-obligations
- https://www.qt.io/licensing/

This notice is not a completed redistribution compliance audit.
