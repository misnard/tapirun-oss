# Third-party components

The [Apache License 2.0](LICENSE) covers the original code of Tapirun. Other
components keep their own licenses.

## What the binaries contain

The Rust dependencies are listed in the `Cargo.lock` file of each crate. The live
viewer is written in Rust, and `wasm-bindgen` generates its JavaScript bindings.
The `tapirun` binary also embeds the XCTest driver, the Android driver and the
sources of the Sentiers apps. The landscapes in Sentiers are drawn by its own
code.

Release archives include two more files:

- `components.json` lists every package of the lock files, including the ones used
  only for tests, builds or other platforms. A package in this list can be absent
  from the binary. The checksums come from the registry archives and are compared
  with the lock files.
- `THIRD_PARTY_NOTICES` gathers the license texts found in those archives. One text
  can cover several packages.

The archives do not include a prebuilt Sentiers app.

## Android example

The Sentiers app for Android uses AndroidX and Kotlin libraries, which have their
own licenses. Gradle downloads them when you build the app. The license declared
in the POM file of each library applies to it.

## Tools you install yourself

The Apple and Android SDKs, system images, the JDK, hypervisors, FFmpeg, FFprobe,
Gradle and coding agents are not part of Tapirun. Check their own terms. The
Python dependencies of the older service are declared in `pyproject.toml` and are
not in the release archives.

## Packages without a license file

The registry archives of `objc2`, `objc2-encode` and `objc2-foundation` declare the
MIT license but do not contain its text. See the
[authors' explanation](https://github.com/madsmtm/objc2/blob/d7d2fa23ceaa5e6096c923b081040e5d81b3b9df/LICENSE.md),
including their note on generated interfaces. The macOS CLI uses those bindings
to access frameworks installed on the developer's Mac. It looks up simulator
interfaces at runtime. No Apple framework, SDK header, Xcode installation,
simulator runtime or compiled iOS app is bundled with the CLI.

The [Xcode and Apple SDKs Agreement](https://www.apple.com/legal/sla/docs/xcode.pdf)
addresses macOS distribution in section 2.4 and limits redistribution of Apple
software in sections 2.5–2.7. Review the applicable agreement and the upstream
note before redistributing a macOS build. The license of this project grants
no rights to Apple software.

The archives of `uuid-simd` and `vsimd` 0.8.0, used by the validation tools, point
to the same [revision of the simd repository](https://github.com/Nugine/simd/blob/d74c030d9dc4f3cae02146d1f497ff62726ef09a/LICENSE).
The Nugine copyright line below applies to both.

Other archives without a license text that offer Apache-2.0 as a choice are used
under that license. Its full text is in [LICENSE](LICENSE).

MIT License

Copyright (c) Mads Marquart and the objc2 contributors
Copyright (c) Steven Sheldon and the rust-objc contributors
Copyright (c) 2021 Nugine

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
