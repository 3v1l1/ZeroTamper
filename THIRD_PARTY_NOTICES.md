# Third-party software notices

ZeroTamper's original source code is licensed under the [MIT License](LICENSE).
Third-party software remains subject to its respective licenses.

## Qt libraries and user rights

ZeroTamper imports Qt Core, GUI and Widgets through PySide6 and Shiboken. The tests also use Qt Test. These components are used under the GNU Lesser General Public License version 3 (LGPLv3). Copyright belongs to The Qt Company Ltd. and the respective contributors. See the [LGPLv3](LICENSES/LGPL-3.txt) and the incorporated [GPLv3](LICENSES/GPL-3.txt). Both texts are included in the source and installation directories.

Depending on the desktop and features in use, Qt may also load Qt SVG, Qt D-Bus, platform support such as XcbQpa on X11, icon and platform plugins, and ICU. ICU and other third-party components have their own licenses and notices. See the [ICU license history](https://github.com/unicode-org/icu/blob/main/LICENSE) and the Qt attributions below.

The installer obtains PySide6 Essentials and shiboken6 separately. The [lock file](requirements.txt) records exact versions and SHA-256 digests. These packages are separate from the MIT-licensed application. Other modules and third-party code in a wheel can have additional terms. See [Qt for Python licensing](https://doc.qt.io/qtforpython-6/licenses.html), [Qt attributions](https://doc.qt.io/qt-6/qt-attribution.html) and [Qt source archives](https://download.qt.io/official_releases/).

You may modify and replace these libraries and reverse engineer the application to debug modifications to them. The application loads shared libraries at runtime. The default installation is under `~/.local/share/zerotamper` or `$XDG_DATA_HOME/zerotamper`. To use compatible modified libraries, close the application, back up your installation and use the installation's `.venv/bin/python -m pip install --no-index --no-deps --force-reinstall` followed by the two local wheel paths. Use matching, interface-compatible builds of PySide6 Essentials, Shiboken and Qt that meet the runtime security requirements. Relaunch with `launch.sh` in that directory. The installer checks the original downloads. Replacing libraries changes the tested configuration.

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
installed by the user. Offline wheelhouses are user-supplied. This source archive includes no Qt wheels.

ZeroTamper does not relicense these components.

Actual installed versions, bundled Qt modules, transitive dependencies
and applicable redistribution obligations must be reviewed before
publishing a binary or bundled distribution.

## External services

VirusTotal is an independent third-party service subject to its
own terms and privacy policy.

ZeroTamper is not affiliated with or endorsed by these projects
or their respective maintainers.
