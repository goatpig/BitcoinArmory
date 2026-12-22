---
layout: page
title: Build Armory from source
description: "How to build Armory 0.97 and 0.96.x from source on Linux, macOS and Windows, and how to check the signed git tags."
id: building
permalink: /docs/building/
---

* Table of Contents
{:toc}

Precompiled binaries, with a GPG-signed list of their SHA256 hashes, are available on the [Download](/releases/) page. Building from source is useful if there is no binary for your platform, or if you want to audit exactly what you run.

## Build instructions

Build instructions are kept in the source repository, next to the code they describe, so they stay in sync with it.

**Armory 0.97** (upcoming release, developed on the `rc2_fixes` branch):

 - [Linux](https://github.com/goatpig/BitcoinArmory/blob/rc2_fixes/build_instructions/linux/linux.md)
 - [Windows](https://github.com/goatpig/BitcoinArmory/blob/rc2_fixes/build_instructions/windows/Windows_build_notes.md)
 - [macOS](https://github.com/goatpig/BitcoinArmory/blob/rc2_fixes/build_instructions/osx/macos.md) (tested on Apple Silicon; not tested on Intel Macs)

**Armory 0.96.x** (current stable release, `master` branch):

 - [Linux](https://github.com/goatpig/BitcoinArmory/blob/master/linuxbuild/Linux_build_notes.md)
 - [macOS](https://github.com/goatpig/BitcoinArmory/blob/master/osxbuild/macOS_build_notes.md)
 - [Windows](https://github.com/goatpig/BitcoinArmory/blob/master/windowsbuild/Windows_build_notes.md)

## Verifying source code authenticity

Releases from 0.95.0 onwards are tagged in the git repository with a tag signed by the [Armory signing key](/docs/verify). First import the key by its full fingerprint:

~~~ bash
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 745D707FBA53968BDF63AA8D8C5211764922589A
~~~

Then clone the repository and check the tag you want to build:

~~~ bash
git clone https://github.com/goatpig/BitcoinArmory.git
cd BitcoinArmory
git tag -v v0.96.5
~~~

Git must report a `Good signature` and the primary key fingerprint `745D 707F BA53 968B DF63  AA8D 8C52 1176 4922 589A`. Some versions of GPG print it without spaces. Only then check the tag out:

~~~ bash
git checkout v0.96.5
~~~

Replace `v0.96.5` with the release you want to build (the 0.96.0 release is tagged `v0.96`). All releases are listed on the [GitHub releases page](https://github.com/goatpig/BitcoinArmory/releases).

Exceptions: the 0.94.0 and 0.94.1 tags and the `0.97-RC1` pre-release tag are not signed. The `v0.86-beta` to `v0.93.3` release tags were signed with the old Armory Technologies key, `Alan C. Reiner (Armory Signing Key)`, fingerprint `821F 1229 36BD D565 366A  C36A 4AB1 6AEA 9883 2223`, kept in the [v0.93.3 source tree](https://github.com/goatpig/BitcoinArmory/blob/v0.93.3/PublicKeys/ReinerCodeSign.asc). Older tags are not signed.
