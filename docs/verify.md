---
layout: page
title: Verify a download
description: "How to verify an Armory download: import goatpig's signing key by its full fingerprint, check the signed hash file and compare checksums."
permalink: /docs/verify
id: verify
---

* Table of Contents
{:toc}

Only download Armory from the [GitHub releases page](https://github.com/goatpig/BitcoinArmory/releases); other websites offering "Armory" downloads are not run by the Armory developers. Always verify Armory binaries before you run them. Verification proves that the file you downloaded is exactly the one the Armory developers signed, and was not modified by a compromised mirror, a malicious link or a network attacker.

## 1. Get the Armory signing key

You need GnuPG: it is included in most Linux distributions; on macOS use [GPG Suite](https://gpgtools.org/) or `brew install gnupg`; on Windows use [Gpg4win](https://www.gpg4win.org/).

Stable Armory releases since 0.94 are signed with goatpig's offline signing key:

<!--email_off-->

~~~
goatpig (Offline signing key for Armory releases) <moothecowlord@gmail.com>
Fingerprint: 745D 707F BA53 968B DF63  AA8D 8C52 1176 4922 589A
~~~
{: .signing-key}

<!--/email_off-->

Import it **by its full fingerprint** (short 8-character key IDs such as `4922589A` can be forged and should not be relied on):

~~~ bash
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 745D707FBA53968BDF63AA8D8C5211764922589A
~~~

The same key is also published in the source repository at [`PublicKeys/goatpig-signing-key.asc`](https://github.com/goatpig/BitcoinArmory/blob/master/PublicKeys/goatpig-signing-key.asc), so you can cross-check it from a second source:

~~~ bash
curl -sSLO https://raw.githubusercontent.com/goatpig/BitcoinArmory/master/PublicKeys/goatpig-signing-key.asc
gpg --show-keys --with-fingerprint goatpig-signing-key.asc
~~~

On Windows, type `curl.exe` instead of `curl`.

Make sure the fingerprint printed by GPG matches the one above exactly. If the key server did not work, import the key from this file: `gpg --import goatpig-signing-key.asc`.

## 2. Download the release files

From the [GitHub releases page](https://github.com/goatpig/BitcoinArmory/releases), download:

 - the installer or package for your platform, and
 - the GPG-signed SHA256 hash file published with the same release: `sha256sum.txt.asc` for 0.96.5 (the name varies between older releases, for example `sha256sum.asc` for 0.96.4).

In the commands below, replace `SIGNED_HASH_FILE` with the name of that file and `DOWNLOADED_FILE` with the name of the installer or package.

## 3. Check the signature of the hash file

~~~ bash
gpg --output hashes.txt --decrypt SIGNED_HASH_FILE
~~~

This checks the signature and writes only the signed text to `hashes.txt`. Use `hashes.txt` in the next step, not the file you downloaded: text added outside the signed part does not break the signature. If GPG says that `hashes.txt` already exists, answer `y` to overwrite it.

You must see `Good signature from "goatpig (Offline signing key for Armory releases)"` and the primary key fingerprint `745D 707F BA53 968B DF63  AA8D 8C52 1176 4922 589A`. Some versions of GPG print it without spaces.

The warning `This key is not certified with a trusted signature` only means that you have not personally certified the key in your keyring; it is expected. If you see `BAD signature`, any other error, or no `Good signature` line, stop: delete `hashes.txt` and the files you downloaded. GPG can write `hashes.txt` even when the check fails.

## 4. Check the hash of your download

Pick your operating system:

<div class="os-tabs" role="group" aria-label="Choose your operating system">
<input type="radio" name="os" id="os-linux" checked>
<label for="os-linux">Linux</label>
<input type="radio" name="os" id="os-macos">
<label for="os-macos">macOS</label>
<input type="radio" name="os" id="os-windows">
<label for="os-windows">Windows</label>

<div class="os-tabs__panel os-tabs__panel--linux" markdown="1">

~~~ bash
sha256sum --ignore-missing -c hashes.txt
~~~

The file you downloaded must be reported as `OK`, and no line may say `FAILED`.

</div>
<div class="os-tabs__panel os-tabs__panel--macos" markdown="1">

Print the hash of your download and compare it with the line for that file in `hashes.txt`:

~~~ bash
shasum -a 256 DOWNLOADED_FILE
~~~

The two hashes must match exactly.

</div>
<div class="os-tabs__panel os-tabs__panel--windows" markdown="1">

In PowerShell, print the hash of your download and compare it with the line for that file in `hashes.txt`:

~~~ powershell
Get-FileHash .\DOWNLOADED_FILE -Algorithm SHA256
~~~

The two hashes must be the same. PowerShell prints letters in upper case and `hashes.txt` uses lower case; that difference does not matter.

</div>
</div>

If anything does not match, delete the file and do not run it.

## Verifying the source code

Most releases are also tagged in the git repository with a signed tag. See [Build from source](/docs/building/) for how to check a tag with `git tag -v`, and for the older releases signed with a different key.
