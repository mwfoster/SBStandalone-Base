# vinrelay

Small receiver that lets the paired phone page send an MP3 to the Radio in
64 KB pieces while the Radio plays it. Listens on port 18924. Only a player on
the Radio itself can open a transfer; the phone then needs its random token.

Not part of the CMake build yet. Compile `vinrelay.c` with
`../sbwebserver/third_party/mongoose.c` as a static ARMv5TE soft-float program,
copy it to `/mnt/sbdata/applets/StandaloneBase/vinrelay`, and start it from
`/etc/init.d/rcS.local`:

    vinrelay=/mnt/sbdata/applets/StandaloneBase/vinrelay
    if [ -x "$vinrelay" ]; then "$vinrelay" </dev/null >/dev/null 2>&1 & fi
