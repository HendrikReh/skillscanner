# Checking dependencies

The app and the command-line tools have separate lockfiles. CI checks both on pull requests, pushes and every Monday. Run the same checks from the repository root.

~~~sh
cargo install cargo-deny --locked --version 0.19.0
cargo deny --locked check advisories licenses
cargo deny --manifest-path app/Cargo.toml --locked check -c deny.toml advisories licenses
~~~

Review the dependency chain for each advisory. Prefer a patched version and run the tests for the affected workspace. The unmaintained-crate check is scoped to workspace crates. Check transitive maintenance notices separately with `cargo audit --file app/Cargo.lock` and `cargo audit` and track them with their upstream owners. Record the reason, reviewer and review date for any advisory exception.

The license list in [deny.toml](../deny.toml) reflects the current Rust dependencies. MPL exceptions apply only to the named crates. Check new license terms and distribution obligations before expanding the list. This check covers Rust crates. The guest packages and bundled assets need separate review when preparing a release.

## Third-party notices

Most licenses of our dependencies ask for their copyright notice and text in every copy of a built
program. [THIRD_PARTY_NOTICES.txt](../THIRD_PARTY_NOTICES.txt) has them for all programs on Apple
silicon: the app, its virtual machine helper, the command-line program and the background service.
The Mac app contains the file, and its About dialog opens it. GitHub releases have no built
command-line programs. Anyone who passes on a program built from this source has to add the file.

Update it after every change to a lockfile. This needs an Apple silicon Mac and downloads the
locked crates if they are not there yet.

~~~sh
rustup component add rust-src --toolchain stable
python3 -I tools/notices.py write
git diff THIRD_PARTY_NOTICES.txt
~~~

`python3 -I tools/notices.py check` fails when the file does not match both lockfiles. CI runs it,
and so does `tools/macos.py build` before it builds the app.

- **Crates.** The list is the one of `cargo tree` for normal and build dependencies. The file has
  every license, copyright and notice file from each package, except those of its tests.
- **Missing texts.** The tool compares the texts with the license that the package declares, and
  stops when one is missing. Add it to [tools/licenses](../tools/licenses) with its source. The same
  folder has the texts for code that a package took from elsewhere without repeating its license.
  Look for such code when you add a dependency, because the tool cannot find it.
- **Mozilla Public License 2.0.** `option-ext` is in the programs and `cbindgen` only takes part in
  the build. The file says where to download their source code. `dwrote` is only for Windows, so it
  is not in the file.
- **Rust's own library.** It is in every program, but in no lockfile. Its part comes from the
  toolchain that ran `write`, and `check` does not compare it. Run `write` before a release.

### Bundled assets

Reviewed on 2026-12-26 for `gpui 0.3.0` and `gpui-kit 1.1.0`. Review them again when these change.

| Asset | Origin | License |
| --- | --- | --- |
| 101 interface icons | [Lucide](https://lucide.dev), partly from Feather, and GPUI Kit, all through `gpui-kit-assets` | ISC, MIT and Apache 2.0. The texts are in the file. |
| Colors and themes | `gpui-component` | Apache 2.0. The text is in the file. |
| App icon | [branding](../branding), our own | The one of Skillscanner |
| Fonts | None. The app uses the ones of macOS. | |
| Guest system for trials | Not in the app. `skillscanner vm prepare` downloads its packages. | The ones of the packages |

## Desktop maintenance review

On 2026-12-25, `cargo audit` reported zero known vulnerabilities in both lockfiles. The app had five
maintenance notices. The root workspace had none. The review used RustSec database revision `bc59f0e1a3b4`.

| Locked dependency | Where it enters the app | What would remove the notice |
| --- | --- | --- |
| [paste 1.0.15](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) | `gpui-kit 1.1.0` → `gpui-component 1.1.0` uses this build-time macro. | The component library must replace its macro dependency. Updating the separate `pastey` package leaves `paste` in the graph. |
| [ttf-parser 0.25.1](https://rustsec.org/advisories/RUSTSEC-2026-0192.html) | `gpui 0.3.0` depends on it directly. The WGPU renderer also uses it directly and through `cosmic-text` and `fontdb 0.23.0`. | Both the core and renderer paths need a maintained font reader. |
| [zbus_names 4.3.5](https://rustsec.org/advisories/RUSTSEC-2026-0371.html), [zvariant 5.15.1](https://rustsec.org/advisories/RUSTSEC-2026-0370.html) and [zvariant_derive 5.15.1](https://rustsec.org/advisories/RUSTSEC-2026-0372.html) | Linux GPUI pulls in `accesskit_unix 0.22.1` and `ashpd 0.13.13`. Their D-Bus paths still use `zbus 5.19.0` and standalone crates. These paths are absent from the Apple silicon macOS build. | The Linux platform and accessibility dependencies need to migrate to the integrated modules in zbus 6. The parallel zbus 6 dependency does not replace the version 5 paths. |

The published `gpui-kit` release matched the locked version. A compatible update dry run retained all five
packages. No exception was added. When the UI dependencies change, compare the affected targets again,
repeat the audits above and run the desktop tests.

~~~sh
cargo update --manifest-path app/Cargo.toml --dry-run
cargo tree --manifest-path app/Cargo.toml --locked --target all -e normal,build -i ttf-parser
cargo tree --manifest-path app/Cargo.toml --locked --target aarch64-apple-darwin -e normal,build -i paste
cargo tree --manifest-path app/Cargo.toml --locked --target x86_64-unknown-linux-gnu -e normal,build -i zvariant
cargo test --manifest-path app/Cargo.toml --locked --workspace
~~~
