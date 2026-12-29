# Share a public podcast episode

## Install once

1. Back up your existing Radio applet and Base web file. This build targets Standalone Base 0.7.9. It has been tested with simulated playback, not on a physical Radio.
2. Put StandaloneRadio-0.9.22-podcasts.2.zip in a directory named dist. Install it using the podcasts branch of Radio/scripts/deploy_dist.py or your normal applet installation method. This ZIP contains only the Radio applet.
3. On a compatible Base installation, replace /usr/share/jive/applets/StandaloneBase/app.js with the supplied app.js from Base/native/sbwebserver/web/js. This is a web asset, not a separate app. No new Base server binary is required. Reload the portal without its cached JavaScript. A Base update may replace this file.
4. On the Radio choose Standalone Radio → Podcasts → Enable phone sharing. Anyone with permission to edit stations in the paired portal can now interrupt playback and wake the Radio. Turn this off in the same menu when not needed.
5. On your phone, open the Radio's local Base portal on the same network and pair it. Check that the device clocks are within two minutes.

## Send an episode

In the paired web portal choose Standalone Radio → Play shared episode. Paste an Apple Podcasts or open.spotify.com/episode link. Select Find episode, check the show and date, then tap Play on Radio. You can also search by title. A single shared station is reused. The Radio checks for changes every two seconds. The browser confirms the save, not audible playback. If playback does not start, reopen Podcasts and select the saved episode.

## Share sheet shortcut

Use the Base portal's own address, including its port. For example, if the portal is at http://192.168.1.42:8080/ the shortcut should open that address followed by #episode= and the URL-encoded episode link. The browser must be paired. The shortcut opens the matching page. Tap Play on Radio to confirm.

- iPhone or iPad: in Shortcuts create “Play on Radio”, turn on Show in Share Sheet, and accept URLs and text. Add URL Encode for Shortcut Input. Add a Text action containing your portal address followed by #episode= and the encoded result variable. Pass that text to Open URLs. From the podcast app choose Share → Play on Radio.
- Android: in HTTP Shortcuts create a static global variable with Allow Share enabled for text. Create a browser shortcut opening the portal address followed by #episode= and insert the shared variable with the variable picker. URL-encode the value once if available. Use the paired browser. Alternatively use Copy link and the portal form.

## What plays

Apple links are matched by episode ID in the latest 200 catalog entries for the linked show. For Spotify links your phone requests the public title from Spotify oEmbed, then looks up the title in Apple's US catalog. Only matching normalized titles are offered automatically. Confirm the show, especially for common titles. If necessary, search by title manually. Shortened links need to be expanded first.

Your phone sends the lookup to the relevant catalogs. The Radio plays the publisher's public MP3. No Spotify account, premium audio, songs, albums, private feeds or Spotify Connect playback is involved. No always-on PC is required. Direct links can expire and lack seek metadata. Re-share if a link expires. No audio is sent from your phone.
