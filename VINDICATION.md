# VINdication on the Squeezebox Radio

This release adds a date browser to Standalone Radio and the paired Base portal. The index is a snapshot of the dated entries on [VINdication](https://vindication.neocities.org/), with 297 listings in 25 years. It includes the WFMU 2017 entry. It does not include audio or request Dropbox recordings. For two entries labeled 2014 on the 2015 page, the page year and matching file dates were used. Unlabeled links were excluded.

## Install

Back up your applet and web file. Put StandaloneRadio-0.9.22-podcasts.3.zip in a folder named dist and use the podcasts branch Radio/scripts/deploy_dist.py installer. On a compatible Standalone Base 0.7.9 installation replace /usr/share/jive/applets/StandaloneBase/app.js with the supplied app.js. Refresh the paired portal without cached JavaScript. No new Base server binary is required. Restoring the backup reverses the applet and web changes.

## Play recordings from your library

1. Use a folder of MP3 recordings you have permission to play. A NAS serving files over HTTP on your trusted home network works without a PC. The folder must be reachable from the Radio at a private IPv4 address. Use a read-only share without credentials and keep it off the public internet. SMB paths, Dropbox previews, ZIP, WMA and ASF files aren't playable through this feature.
2. Name the recordings as shown in the phone browser, for example 2015-07-04.mp3. Store them directly inside the folder, without year subfolders. For split recordings use the suffixes -part1 and -part2. The April 18, 2015 variants use -full, -no-pledges and -pledges-only. July 30–31, 2014 uses 2014-07-30.mp3.
3. In Base choose Standalone Radio → VINdication. Enter the folder URL, such as http://192.168.1.20:8000/Vin/ and save. The library uses one station entry. Disable or delete it in the Stations list to disconnect it. Alternatively, add individual Single MP3 episodes with matching filenames on your local network. These take priority over the folder.
4. On the Radio open Standalone Radio → VINdication → year → date to start playback. Open the context menu for the queue, favorites and played status. The browser shows all catalog dates, including files absent from your collection. A configured folder is not scanned. If a recording is missing the playback attempt will fail. Reopen the year after changing your library.
5. To play from the phone, first enable Standalone Radio → Podcasts → Enable phone sharing. Then choose VINdication in the portal, pick a year and tap Play on Radio. The Radio must have an accurate clock. Shared playback uses the existing single shared slot, with a two-minute freshness limit. Your library must remain reachable during playback.

## Verification

The applet passed its dry-run installer validation. Lua tests cover year and date selection, folder and individual episode matching, and dispatch to the playback callback. The portal has matching identifiers and tests for all 297 paths. Physical playback, server availability and individual recordings have not been verified.
