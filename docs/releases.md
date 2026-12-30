# Verify a release

Maintainers preparing a candidate should also follow the [release readiness process](development/release-gates.md).

The first release, [v0.1.0](https://github.com/HendrikReh/skillscanner/releases/tag/v0.1.0),
predates these checks. GitHub's automatic source links are outside this verification process.
For subsequent stable tags, verify the source archive, checksum and any signed app together.

## Download and verify

Use Python 3.11 or later and an authenticated [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)
with support for source and signer checks. Run the verifier from a trusted checkout.
Get the expected tag and full commit ID from a trusted record of the reviewed revision,
independently of the download. For example, with a locally verified release tag, set
`TAG` to that tag and run the following from the checkout root.

```sh
COMMIT=$(git rev-parse --verify "refs/tags/$TAG^{commit}")
python3 -I tools/release.py fetch "$TAG" "$COMMIT" verified-release
```

For a release with a macOS app, use the following command **instead** on an Apple
silicon Mac with Xcode's command line tools. Set `TEAM` to the expected ten-character
Apple Team ID from a trusted maintainer record independent of the download. If you
cannot confirm the team, stop before installing.

```sh
COMMIT=$(git rev-parse --verify "refs/tags/$TAG^{commit}")
python3 -I tools/release.py fetch "$TAG" "$COMMIT" verified-release --apple-team "$TEAM"
```

The destination must be new. For files you already downloaded, replace `fetch` with
`verify`. Both commands require `skillscanner-<tag>-source.zip` and `SHA256SUMS`.
The flag also requires `Skillscanner-<tag>-macos-arm64.zip`. Extra files fail verification.

The source checks compare the ZIP's SHA-256 digest and exact filename with the
checksum file, then verify GitHub build provenance for **both** files. The expected
repository is `HendrikReh/skillscanner`, the signer is its `.github/workflows/release.yml`,
and both the tag ref and source commit must match. Self-hosted runners are excluded.

The app has a separate GitHub attestation covering the final ZIP digest and the
workflow's verification of the signed app. The build runs on the maintainer's Mac.
The verifier also checks the app and helper locally against the expected Developer ID
team, identifiers, architecture, hardened runtime, timestamps and entitlements. It
checks the version and commit in the signed bundle, requires the notices of its libraries,
validates the attached Apple notarization ticket and asks Gatekeeper to assess the app.
Version 0.2.0 has no notices. The verifier accepts that for its published commit only.

Wait for the command to print **Verified** and exit successfully before unpacking.
A failed check can leave unverified files in the destination. A checksum alone cannot
authenticate two files replaced together. If a mismatch persists, use the
[private reporting channel](../SECURITY.md).

## Prepare and publish

1. Review the release commit, including the workflow and verifier. Check that regular CI
   passed, both Cargo versions match and the tag is protected against unauthorized changes.
   Use a new stable tag of the form `vMAJOR.MINOR.PATCH`. Never move a published tag.
2. Push the reviewed tag through the project's release process. The release workflow checks
   that the tag, checkout and event commit agree. It reads an allowlist of public source
   files from Git, preserving executable bits and excluding editor, tracker and local
   state. It writes the two files into a run artifact, then tests and builds the archived
   workspaces on macOS with locked dependencies and checks the CLI version.
3. Wait for **both** the package and attest jobs to succeed. A failed build can leave an
   unsigned run artifact. The separate signing job checks the exact file set and checksum,
   creates [GitHub provenance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
   and verifies the resulting bundle. Only the attestation jobs get an OIDC token and
   permission to write attestations. They do not check out or execute project code.
4. Download the successful run's `source-<run-id>-<attempt>` artifact within 30 days.
   Extract the Actions wrapper into a new directory and use `verify` on the two files
   before attaching them unchanged to the matching draft release. For an app release,
   follow [Signed macOS app](#signed-macos-app) before publishing. Publish manually.
   The workflow has no permission to create or edit releases.
5. Check the **published** job after publication. It downloads the expected assets and
   repeats the verification against GitHub's attestation service. This check runs after
   publication and cannot prevent a bad upload. If it fails, pause distribution and
   investigate. Rerun `fetch` after any asset change.

To rehearse packaging locally, check out the tag in a separate clean checkout and run
`python3 -I tools/release.py package "$TAG" "$COMMIT" dist`. Packaging creates no attestations.

## Signed macOS app

Use an Apple silicon Mac with Xcode, Python 3.11 or later, Rust stable via rustup,
and a Developer ID Application certificate with its private key in Keychain.
Keep signing credentials on that Mac. In Terminal, run
`security find-identity -v -p codesigning`. On the Developer ID Application line,
set `IDENTITY` to the 40-character fingerprint and `TEAM` to the ten-character
Team ID in parentheses.

Set up the `Skillscanner` [notarization profile](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)
once in the signing user's Keychain. Choose one of the following methods.

**App Store Connect team key.** In [App Store Connect](https://appstoreconnect.apple.com/),
open **Users and Access → Integrations → App Store Connect API → Team Keys**.
Use a dedicated key with Developer access. [Team keys](https://developer.apple.com/documentation/appstoreconnectapi/creating-api-keys-for-app-store-connect-api)
can access all apps on the team. Apple lets you download the private key only once.
Store it securely outside the checkout. Set `KEY_FILE` to the full path of the
`.p8` file, `KEY_ID` to the matching Key ID and `ISSUER_ID` to the Issuer ID
shown on the Team Keys page. The Issuer ID is a UUID, distinct from `TEAM`.

```sh
xcrun notarytool store-credentials Skillscanner --key "$KEY_FILE" --key-id "$KEY_ID" --issuer "$ISSUER_ID" --validate
```

**App-specific password.** Sign in at [account.apple.com](https://account.apple.com).
Under **Sign-In and Security**, choose **App-Specific Passwords** and
[generate a password](https://support.apple.com/en-us/102654) for Skillscanner.
Run this command on the signing Mac using the account that will submit the app.

```sh
xcrun notarytool store-credentials Skillscanner --team-id "$TEAM"
```

Enter your developer email and the generated password at Apple's prompts in Terminal.
Keep the password out of shell commands, chat and files.

**Check the profile.** After either method, run `xcrun notarytool history --keychain-profile Skillscanner --output-format json >/dev/null`.
If the profile is missing, check the macOS user and the exact profile name before
trying setup again.

Before you tag, run `python3 -I tools/notices.py write` with the Rust version for the build and
commit any change. The app contains [the notices of its libraries](dependencies.md#third-party-notices),
and `build` stops when they do not match the lockfiles.

Start in a clean checkout of the reviewed tag with both Cargo versions matching it.
Set `TAG` and `COMMIT` as above. Pick a fresh work directory for each build.

```sh
mkdir -p target
WORK="$PWD/target/signed-app"
python3 -I tools/macos.py build "$WORK" --team "$TEAM" --identity "$IDENTITY" --tag "$TAG" --commit "$COMMIT"
python3 -I tools/macos.py notarize "$WORK" --team "$TEAM" --profile Skillscanner --tag "$TAG" --commit "$COMMIT"
python3 -I tools/macos.py verify "$WORK/Skillscanner-$TAG-macos-arm64.zip" --team "$TEAM" --tag "$TAG" --commit "$COMMIT"
```

The tool signs the helper first. Only the helper receives the virtualization entitlement.
The notarization step submits the signed app to Apple. If waiting times out, rerun the
same `notarize` command with the original directory. It saves the submission ID in
`submission.json`. For a rejection, inspect `xcrun notarytool log "$ID" --keychain-profile Skillscanner`,
correct the problem and start a fresh build. The final ZIP appears only after stapling
and verifying the repackaged app. For a local preview omit both `--tag` and `--commit`
throughout. Its signed revision is `local` and it cannot pass a tagged release check.

Before publishing, set the GitHub Actions repository variable
`SKILLSCANNER_APPLE_TEAM_ID` to the expected public Team ID and make that ID available
to users through a trusted channel. Leave the variable unset for source-only releases.
Attach only the verified app ZIP alongside the two source assets. Keep `SHA256SUMS`
unchanged. It covers the source ZIP.

After publication, **check-app** verifies the uploaded app on macOS. **attest-app**
signs the resulting digest and verification record in a separate job. Wait for
**published** to verify all three assets before announcing the download.
