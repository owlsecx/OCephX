<h1 align="center">🦉 OCephX</h1>

<p align="center"><b>Offline Ceph Storage-Cluster Configuration Auditor</b><br/>
cephx · msgr2 wire encryption · keyrings &amp; caps · RGW · CephFS · dashboard</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAudit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCephX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only clusters you administer. OCephX reads configuration offline and changes nothing. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCephX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCephX audits a Ceph storage cluster's configuration offline. It checks `cephx`
authentication, `msgr2` wire encryption, keyring file permissions and
capability grants, and the exposure of RGW (S3/Swift), CephFS and the Ceph
dashboard. Findings map to CWE / MITRE ATT&CK with a 0–100 score, an A+…F grade
and hardened config templates.

---

## 💭 Why I built this

Ceph is powerful and sprawling, and its security knobs are easy to get wrong: a
cluster left on `auth_*_required = none`, msgr2 not enforced so traffic is in the
clear, an admin keyring that's world-readable, a client key with `caps mon =
allow *`. Those live across `ceph.conf` and a pile of keyrings, and checking them
by hand is tedious. I wanted one offline auditor that reads the config and
keyrings, flags the weak auth / encryption / capability grants, and prints the
hardened settings — without querying a live cluster. That is OCephX.

---

## ✨ Features

- **cephx** authentication checks (`auth_*_required`, client caps)
- **msgr2** / wire-encryption enforcement review
- **Keyring** file-permission and capability-grant analysis
- **RGW**, **CephFS** and **dashboard** exposure checks
- Read-only discovery under a root (`--root` / `--scan`)
- CWE + MITRE ATT&CK mapping, 0–100 score, A+…F grade
- Hardened config templates; `--demo` self-test; `--fail-on` CI gate
- Exports TXT / MD / JSON / CSV / SARIF

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCephX` from the
[v1.0 release](https://github.com/owlsecx/OCephX/releases/tag/v1.0):

```bash
chmod +x OCephX
./OCephX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCephX.git
cd OCephX
python3 -m ocephx --help
```

---

## 🚀 Usage

```bash
OCephX                                   # interactive menu
OCephX --demo                            # self-test
OCephX --conf /etc/ceph/ceph.conf
OCephX --root /mnt/image --scan --format sarif -o ceph.sarif --fail-on high
OCephX --list-rules
```

Run `python3 -m ocephx` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
ocephx/
ocephx/__init__.py
ocephx/__main__.py
ocephx/ansi.py
ocephx/audit.py
ocephx/cli.py
ocephx/cluster.py
ocephx/configuration.py
ocephx/demo.py
ocephx/discovery.py
ocephx/entry.py
ocephx/findings.py
ocephx/hardened_templates.py
ocephx/knowledge.py
ocephx/menu.py
ocephx/modules.py
ocephx/paths.py
ocephx/rendering.py
ocephx/rules.py
ocephx/save.py
ocephx/summary.py
ocephx/ui.py
ocephx/values.py
```

---

## 🔍 Transparency

OCephX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OCephX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OCephX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
