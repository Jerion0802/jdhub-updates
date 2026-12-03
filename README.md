# Jerion Dynamics · JD Hub Updates (public distribution only)

This repository is the **public release endpoint** for JD Hub customers. It must
never contain the JD Hub source code, developer credentials or private signing
keys. The customer Windows program checks its **RSA-PSS signed catalog** and
verifies each download with a signed SHA-256 digest.

## Release asset naming (exact)

| Component | Release asset filename | Customer behavior |
| --- | --- | --- |
| Windows app | `JDHub-v1.20.3.zip` | Background check and verified download; silent install when JD Hub exits |
| Original ESP32 wheel | `JDWheel-ESP32-v4.31.4.bin` | Version detection; user-approved authenticated Wi-Fi OTA; post-reboot verification |
| Managed ETS2 plugin | `JDHub-ETS2-v1.0.2.dll` | Verified update while ETS2 is closed; current UI requires user confirmation |

Use the correct semantic version for each component. The catalog generator
chooses the highest released version of **each product independently**.
Drafts and prereleases are never offered to customers.

Do **not** release ESP32-S3 CB firmware, CH32 ICL2 firmware or Arduino `.ino`
files under the wheel-firmware asset name. The firmware should report the same
version as the release name; otherwise verification after OTA will not succeed.

## Signed catalog

`release:published` triggers `.github/workflows/publish-jd-updates.yml`. The job
runs its offline cryptographic tests, lists all eligible published assets,
checks each file's real SHA-256 digest, signs the catalog with the GitHub Actions
secret `JD_PUBLISHER_PRIVATE_KEY`, and uploads `jdhub-updates.json` to the
`updates-stable` release. The secret must match `publisher-public.pem` and the
public key embedded in the private JD Hub source.

The catalog is served at:
`https://github.com/Jerion0802/jdhub-updates/releases/download/updates-stable/jdhub-updates.json`

If a signing secret is missing, the key is wrong, or a release asset cannot be
fetched or verified, the job **fails closed**. No unsigned catalog is issued.

## How to publish

- Windows: Build the tested Windows app in the **private** source repository;
  use the `Create-Customer-Release-Draft.ps1` developer helper. Publish only
  after running and verifying the generated setup EXE on Windows.
- Original wheel: Compile its tested `.ino` into a real **application image**
  `.bin` (not a bootloader/partition image); use
  `Create-Wheel-Firmware-Release-Draft.ps1 -Version 4.31.4 -BinPath ...`.
  Publish after an actual paired-device OTA test.
- Game plugin: Upload a release asset named `JDHub-ETS2-vX.Y.Z.dll` after
  compiling and validating the managed ETS2 plugin.

After publishing, check the `Build signed JD Hub update catalog` workflow. Its
job must be green, and the `updates-stable` asset must contain all published
components. Nothing should require the end user to open GitHub or install CLI tools.
