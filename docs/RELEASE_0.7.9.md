# Standalone Base 0.7.9

- Add physical-device **Standalone Base > Repair Installer Setup** for abandoned,
  receipt-less setup directories after early installation failures. Preserve
  active applets and rollback data; archive instead of deleting setup evidence.
- Attempt the same safe archival automatically when a new transaction constructor
  fails. This does not prevent or resolve the underlying memory exhaustion.
- Remove persistent artwork caching, including NAND-backed conversion scratch
  files. Repeated requests fetch and convert again; concurrent identical requests
  still share an active job. Temporary conversion files use RAM and are cleaned up.
- Use the existing 512 KiB compressed-input limit for RAM-backed image downloads.
  Larger images can use the configured external fallback when eligible.

No native audio decoder, output buffer, thread-priority or recovery changes.
No Audio Diagnostics integration or LMS runtime dependency is added.

## Local installation and checks

Build with `sh scripts/build-release.sh baby` (or `fab4` / `rg35xxh`), using the
existing platform toolchain prerequisites. Packages are independently validated
by `scripts/verify-release.py`. This release is not published to the public
catalog merely by building or deploying it locally.

After installation, check the displayed Base version, local server connection,
web interface, station playback and artwork. Revisit a station logo to confirm
it still displays without a persistent image cache. The existing cache directory
is no longer used; this update does not automatically erase old cache files.

For installer recovery, open Repair Installer Setup. On a healthy device it
should report no abandoned setup, or preserve a recorded transaction. Only a
verified eligible setup offers archival. Do not introduce failed installations
on a production device just to exercise this action.

A previous package plus the locally saved applet/configuration backup provides
rollback material. Restore through the merged applet path, preserve user
configuration, and restart SqueezePlay after a package rollback. Do not restore
firmware or erase extended storage as part of an applet rollback.

## Validation

All 171 host production tests have passing results, including sequential reruns
for shared-port cases. The WSL test environment needed its stale entropy witness
archived and a private device-filesystem fixture for two pairing tests. The
33 transaction regression cases and physical-menu fixture passed. The original
constructor-failure regression fails against the old source and passes with the
repair. Extended image HTTP/fallback/concurrency/cancellation tests passed.

The Baby package passed ARMv5 EABI, static dependency, content/checksum and
emulated UPnP checks. On a Baby running official 7.7.2 r9663, the package was
installed through the stock installer's transactional download/extraction and
qualification/commit path, with all 104 installed files checked against the ZIP.
The deployment launcher saved the version setting and used SqueezePlay activation
instead of invoking the stock installer's device-reboot completion UI. Its
one-shot installer helper was removed. Local SlimProto and Comet connections,
HTTP access, HTTPS availability and two actual SVG conversions (both reporting
`X-SB-Image-Cache: disabled`) were verified. No device reboot was performed.
Audible playback and prolonged playback remain owner acceptance checks. Fab4
and RG35XX H 0.7.9 builds and physical acceptance were not performed in this run.
