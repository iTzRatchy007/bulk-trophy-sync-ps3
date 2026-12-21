# PS3 Trophy Unlocker (on-console homebrew)

C++11 PSL1GHT homebrew that does the whole trophy unlock on the PS3 itself — no
PC, no FTP, no `pfdtool.exe`. It reads the console IDPS with syscall 867,
resolves the active XMB user to `/dev_hdd0/home/<uid8>`, and only touches that
user's trophy and savedata folders. Trophies: decrypts `TROPTRNS.DAT`, edits
`TROPUSR.DAT` + `TROPTRNS.DAT`, re-encrypts `TROPTRNS.DAT`, updates the
`PARAM.PFD` entry hashes and re-signs `PARAM.PFD`, then drops a
`/dev_hdd0/mms/db.err` marker so the console rebuilds its trophy DB on reboot.
After a reboot, sync trophies from the XMB as usual.

Saves: rebinds the active user's saves to their PSN account ID (decrypted from
`/dev_flash2/etc/xRegistry.sys`, fallback savedata `PARAM.SFO` `ACCOUNT_ID`) by
patching `PARAM.SFO` (`ACCOUNT_ID` + `PARAMS` at +0x30) and recomputing/re-signing
`PARAM.PFD` (hashes 0..3 + signature) for the running user's console IDPS.

## Layout

```
ps3_trophy_hb/
  Makefile            PSL1GHT build (make -> EBOOT.BIN via .self; make pkg)
  sfo.xml             PARAM.SFO for the homebrew (TROPUNLK1)
  source/
    crypto.h/.cpp     AES-128 ECB/CBC, SHA-1, HMAC-SHA1 (self-contained)
    pfd.h/.cpp        PARAM.PFD v3/v4 reader/writer/signer/verifier
    sfotool.h/.cpp    PARAM.SFO parser + account ID reader/patcher
    trophy.h/.cpp     TROPCONF.SFM parser, TROPUSR/TROPTRNS edit logic
    setproc.h/.cpp    per-set inspect/process/backup/atomic write
    currentuser.h/.cpp  active username -> /dev_hdd0/home/<uid8> resolver
    account.h/.cpp    xRegistry.sys PSN account ID parser
    saveproc.h/.cpp   savedata inspect/find-account/resign (SFO + PFD)
    font8x8.h         8x8 bitmap font (public domain, dhepper/font8x8)
    ui.h/.cpp         software framebuffer on RSX + pad polling
    main.cpp          IDPS read, active-user detection, scan, tabs, apply
  tests/
    host_test.cpp     crypto + trophy/PFD + SFO/xRegistry/save resign tests
    real_save/        real save PARAM.SFO/PARAM.PFD fixtures (6 saves)
    xRegistry.sys     real xRegistry.sys fixture
```

## Build

Requires the ps3dev nightly toolchain + [PSL1GHT](https://github.com/ps3dev/PSL1GHT)
on PATH. The toolchain and SDK were installed under `/opt/ps3dev` and
`/opt/psl1ght` in WSL; `tests/build_hb.sh` and `tests/build_pkg.sh` wrap the
env exports.

```bash
export PSL1GHT=/path/to/psl1ght
export PS3DEV=/path/to/ps3dev
export PATH="$PS3DEV/ppu/bin:$PS3DEV/spu/bin:$PS3DEV/bin:$PSL1GHT/bin:$PATH"
cd ps3_trophy_hb
make            # builds trophy_unlocker.self + trophy_unlocker.fake.self
make pkg        # builds trophy_unlocker.pkg (uses default ICON0 + sfo.xml)
```

`trophy_unlocker.fake.self` is the fake-signed build for CFW/HEN — copy it to
the console as `/dev_hdd0/game/TROPUNLK1/USRDIR/EBOOT.BIN` (creating the folder
first), or install the `.pkg`. The app needs CFW (or HEN exposing syscall 867)
so it can read the IDPS.

## Deployed on the console (172.20.10.13)

- `/dev_hdd0/game/TROPUNLK1/USRDIR/EBOOT.BIN` (hash-verified copy of
  `build/pkg/USRDIR/EBOOT.BIN`)
- `/dev_hdd0/game/TROPUNLK1/PARAM.SFO`
- `/dev_hdd0/game/TROPUNLK1/ICON0.PNG`
- `/dev_hdd0/packages/TROPUNLK1.pkg`

Refresh the XMB game list (or reboot), open **PS3 Trophy Unlocker** under Game,
select sets with Cross, press Start. Backups land in
`/dev_hdd0/game/TROPUNLK1/USRDIR/backup/`.

## Controls

| Button | Action |
|---|---|
| Up / Down | move cursor |
| Cross | toggle selected item |
| Square | select all |
| Triangle | deselect all |
| Start | apply (trophy unlock / save resign) on selected items |
| Select | switch tab Trophies <-> Saves |
| Circle | quit |

The active user is resolved from the XMB current username against
`/dev_hdd0/home/<uid8>/localusername`; if it cannot be resolved uniquely the
app fails closed and scans nothing (it never scans other users' homes). Saves
tab reads `/dev_hdd0/home/<uid8>/savedata/*`, shows title/account state, and
resigns selected saves with a backup under `USRDIR/backup/save_<name>_<ts>/`.

## What apply does per set

1. Verifies `PARAM.PFD`, parses `TROPCONF.SFM`, reads `TROPUSR.DAT`.
2. `TROPTRNS.DAT`: detects plaintext magic `818F54AD00010000`, otherwise
   decrypts it with the entry key unwrapped from `PARAM.PFD`
   (AES-128-CBC with the built-in `TROPTRNS.DAT` hash key / syscon key).
3. Backs up `PARAM.PFD`, `TROPCONF.SFM`, `TROPUSR.DAT`, `TROPTRNS.DAT` to
   `/dev_hdd0/game/TROPUNLK1/USRDIR/backup/<set>_<unixtime>/`.
4. Unlocks every locked trophy: skips already-unlocked or already-present in
   `TROPTRNS`, refuses inconsistent synced flags, timestamps after the newest
   known event (1 s after, evenly spread to now, or 30-day backfill on a fresh
   set), rank order base game -> platinum -> DLC. Writes `TROPUSR` type6
   entries (`unlocked=1`, `syncState=0x00001000`, both times), achievement-rate
   bitmask, get counters, last-get/last-update; appends `TROPTRNS` slots
   (`seq=used+k+1`, `isExist=2`, `unk2=0x00001000`) and updates type3 counts.
5. Re-encrypts `TROPTRNS.DAT` with the existing entry key, recomputes its
   `PARAM.PFD` hash/size, recomputes the `TROPUSR.DAT` hash, re-signs
   `PARAM.PFD` (bucket chains, entry signature table, top and bottom HMACs).
6. Re-verifies the PFD structure + both file hashes before replacing files,
   writes `TROPTRNS.DAT`, `TROPUSR.DAT`, then `PARAM.PFD` last via `.tmp`+rename.
7. Once at least one set changed, creates `/dev_hdd0/mms/db.err`.

## After applying

Reboot the console (or at minimum restart the XMB) so it recreates the trophy
database, then let the console sync trophies to PSN. The original files stay in
the backup folder if anything needs reverting.

## Host tests (no PS3 needed)

```bash
cd ps3_trophy_hb
g++ -std=c++11 -Wall -Wextra -O2 -Isource tests/host_test.cpp \
    source/crypto.cpp source/pfd.cpp source/trophy.cpp source/setproc.cpp \
    source/sfotool.cpp source/currentuser.cpp source/account.cpp \
    source/saveproc.cpp -o /tmp/trophy_hb_test_bin && /tmp/trophy_hb_test_bin
```

Covers FIPS-197 AES-128, RFC 2202 HMAC-SHA1, SHA-1, fresh/existing/idempotent
unlock paths, error paths (capacity, clock, corrupt slots), a full synthetic
PFD v3 trophy fixture, SFO account patching (synthetic + real fixtures),
xRegistry parsing (synthetic + real fixture for `00000102`/`00000103`),
localusername matching (ASCII + UTF-16BE), and a synthetic save resign
roundtrip (PARAM.SFO patch + PFD rehash/resign + backup + verification).
Current result: `236 checks, 0 failures`.

## Real-console validation

Pulled live sets over FTP from `172.20.10.13` (anonymous webMANftpd) and ran
the same C++ core against them:

| Set | State before | Result |
|---|---|---|
| `00000103/NPWR01264_00` | 47/47 unlocked, 47 synced | inspect OK, PFD v4 verified, all file hashes match |
| `00000103/NPWR01247_00` | 1/71 unlocked (1 synced) | +70 unlocked, synced entry preserved, resign verified, second pass idempotent |
| `00000102/NPWR00560_00` | 51/51 unlocked unsynced | inspect OK, TROPTRNS all_get=52 / used=51 |
| `00000102/NPWR00561_00` | 59/59 unlocked | inspect OK |
| `00000102/NPWR00603_00` | 73/73 unlocked | inspect OK |
| `00000103/NPWR02335_00` | 0/35 unlocked | +35 unlocked, PFD verified, idempotent second pass |

Two real-format tolerances were fixed from live files:

- Fresh `TROPTRNS.DAT` stores `allGetTrophysCount = 0`; populated sets store
  `used + 1`. Parser now treats 0 as zero used entries.
- Real `TROPUSR.DAT` record tables include 10 records (type 8/9/10) and the
  trailing type 10 padding record points at EOF (`offset == len`, `used == 0`).
  Parser allows `offset == len` when `used == 0`.

Real TROPUSR layout was confirmed against live files and apollo-ps3 structs:
type 4 = 96-byte blocks (grade at payload +4), type 6 = 112-byte blocks
(unlocked +4, syncState +8, dt1 +16, dt2 +24), type 5 get count at q5+112,
achievement bitmask at q5+128, last-get q5+64, last-update q5+32, type 7
count at q7+0 (both get/sync counters use `used + 1`).

## Notes

- System trophy files (`TROPSYS.DAT`, `TROPUSR.DAT`, `TROPTRNS.DAT`,
  `TROPCONF.SFM`) use their built-in keys; `PARAM.SFO` index 2/3 use the IDPS
  and 8-digit user id captured from the home folder.
- Only the standard trophy set files in each
  `/dev_hdd0/home/<uid>/trophy/<NPWR...>/` folder are edited; nothing else in
  the home folder is touched.
- PFD v3 and v4 are both supported; v4 derives the real hash key with
  `HMAC-SHA1(keygen_key, sig.hash_key)`.
