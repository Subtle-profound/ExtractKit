# Third-Party Notices

The project's own code is licensed under the MIT License; see [LICENSE](LICENSE).

The Android app (`app/`) compiles against, and packages compiled classes from,
the Shizuku client libraries. They are build inputs and are not stored in this
repository; the exact files are identified by SHA-256 because the local jars do
not embed an upstream version string.

| Component | Version | Source | License | Redistributed in APK | Modified | Notes |
|---|---|---|---|---|---|---|
| `shizuku-api.jar` | local jar, version not embedded; SHA-256 `4315fcd853f487321548be5a997749fe43105fa29aaaa6f6e7a8cdc958a38357` | <https://github.com/RikkaApps/Shizuku> | Apache-2.0 | yes, compiled into `classes.dex` | no | Shizuku client API used by the app UI |
| `shizuku-aidl.jar` | local jar, version not embedded; SHA-256 `584945c98f21b0c4e3ccdb74b51528f89852174c30bb2a4786c43a8ca456e496` | <https://github.com/RikkaApps/Shizuku> | Apache-2.0 | yes, compiled into `classes.dex` | no | AIDL interfaces |
| `shizuku-shared.jar` | local jar, version not embedded; SHA-256 `8557b8c715d374f8da18e148ca5b971d1c7435e91447e6d4f7664403c7328760` | <https://github.com/RikkaApps/Shizuku> | Apache-2.0 | yes, compiled into `classes.dex` | no | shared constants and helpers |
| `shizuku-provider.jar` | local jar, version not embedded; SHA-256 `35aee86b938cb8d06b315c9d73c30f41ec7cfdc10009a5de83733bc5c4db5051` | <https://github.com/RikkaApps/Shizuku> | Apache-2.0 | yes, compiled into `classes.dex` | no | Shizuku provider client |

Shizuku is Copyright (c) RikkaApps and is distributed under the Apache
License, Version 2.0: <https://www.apache.org/licenses/LICENSE-2.0>.

The Android platform `android.jar` is used at build time only (as the
`-classpath`/`--lib` input); its classes are provided by the device at runtime
and are not packaged. No other third-party jars are compiled into the APK in
addition to this project's own classes and the four Shizuku jars listed above.
The Android SDK build tools are used at build time only and are not
redistributed.
