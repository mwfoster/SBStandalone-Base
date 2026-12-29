# Standalone podcasts • experimental build

Use the podcasts branches of [Radio](https://github.com/mwfoster/SBStandalone-Radio/tree/podcasts) and [Base](https://github.com/mwfoster/SBStandalone-Base/tree/podcasts). Keep a backup of settings and your original packages. This is a source fork, not an official update. No physical device test has been performed.

## Get started

1. Install the Radio branch applet using the upstream package deployment instructions. If you already have a compatible Base, its existing OPML directory form works for RSS. The new phone form requires deploying the modified Base web assets using the Base build instructions. Upstream release downloads do not contain these changes.
2. In the paired Base browser portal choose Standalone Radio → Add Podcast. Enter a name and an RSS URL or select Single MP3 episode and enter a direct audio URL. Save. Single MP3 entries use the reserved description [Podcast MP3] and the MP3 codec. Existing OPML entries are listed too. For a directory of feeds use My Radio Stations.
3. Open Standalone Radio → Podcasts on the device or use Control Radio in the portal to navigate its virtual screen. Saving a link does not start playback automatically. No PC is needed during playback.
4. Select a feed, then an episode. Choose play, resume if available, mark played, add to queue, or save a favorite/preset. Choose Queue → Play next to start the queue. The queue is in memory. Stop after current episode inhibits the next queued start once.
5. For supported MP3s use the Playing entry for back 15 seconds or forward 30 seconds. The jump_rew and jump_fwd actions also request these skips. Verify actual button mappings on your firmware.

## Limits and device checklist

- Resume/skip estimates byte offsets from RSS size and duration. It needs a direct MP3 with both fields and HTTP 206 with the requested Content-Range start. Variable bitrate, inserted ads, expired URLs and decoder support can affect results. A rejected range stops playback. Start from the beginning if needed. Plain MP3 links lack RSS duration and size.
- Test with a short public MP3 feed. Pause, switch stations, restart the player, open Continue listening and compare audible position. Check an HTTPS feed, a server ignoring Range, a completed queue item and an interrupted transfer. Play a live station afterwards.
- History holds the 40 most recent entries including played flags. Progress is saved at the first reported position and roughly every minute, plus pause, stop and station change. History retains audio URLs locally, including tokens if supplied. Avoid private links on shared devices. Reopen a refreshed feed to use a changed URL.
- The dedicated menu caches up to four RSS lists of at most 128 KiB each beside stations.json for one hour, with manual refresh. Slots may replace each other. The existing 50 episode parser limit remains. Feed updates happen on demand. There is no background service, playback speed control, synchronized account or independent browser episode player.
- Run python test/run-tests.py with Lupa from the Radio checkout. The Lua tests use mocks for hardware. The Base form check runs with node tests/podcast-form.cjs from Base.
