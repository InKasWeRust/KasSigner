<!--
// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
-->

# Locking your KasSigner with your own key

Step by step, from nothing. No experience with terminals is assumed.

## Tested on

| Unit | Chip | System and tool | Date | Result |
| --- | --- | --- | --- | --- |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5 | ESP32-P4, revision v1.3 | macOS, esptool 4.13.0 | 15 November 2026 | Every step run: locked from blank, Verified OK; updated with signed firmware; unsigned firmware refused; brought back with the signed firmware |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5 | ESP32-P4, revision v3.2 | macOS, esptool 4.13.0 | 13 December 2026 | A new unit, the release firmware installed first and seen working, battery out. Every step run with the BOOT button and the settings file: the flash fuse (step 7b), locked from blank, Verified OK, step 10b. Then updated with signed firmware twice, both Verified OK: once with the BOOT button and the settings file, once the simple way, the tool restarting the unit by itself (1.2 MB in about 2 minutes). The simple way also ran with the battery fitted, two sessions in a row, with no fault |
| M5Stack CoreS3 | ESP32-S3 | macOS, esptool 4.13.0 | 15 November 2026 | On a unit locked earlier: step 10b, and an update with signed firmware (1.2 MB in 18 seconds, in one go). Locking from blank (steps 8 and 9) not run with this guide |
| Waveshare ESP32-S3-Touch-LCD-2 | ESP32-S3 | macOS, esptool 4.13.0 | 15 November and 1 December 2026 | On 1 December, a new unit as it came from its box, nothing of ours installed first, with the autofocus camera and the 1.1.1 files: steps 5 to 10 run, locked from blank, Verified OK, step 10b as the guide says (the three files written in under 10 seconds). That run was a test of the guide: installing the firmware first and seeing the unit work, as "What you need" says, is still the advice. On 15 November, on a unit locked earlier: step 10b, and an update with signed firmware (1.2 MB in 21 seconds, in one go) |

Steps 4 to 6 (the key, signing, checking) touch no unit and are the same
for every unit. Step 10b and the update have been run on every unit.
Locking from blank (steps 7 to 9) has been run on both P4 revisions and on
the Waveshare S3. For the M5 it is written from the tools' and the chip's
source: it is the same chip, and the same bootloader file, as the Waveshare
S3's. Step 7's check of the key blocks is newer than these runs: it has been
run on the M5 and the Waveshare S3, and not on a P4 yet.

The P4 of chip revision 3.2 has extra parts, marked **P4 revision 3.2** in
steps 3 to 10, run so far on macOS only. A P4 of chip revision 3.1 must not
be locked: see "What you need".

Each step says what you should see. **If you see something else, stop there
and do not go on.**

## What this does, in plain words

A new unit runs any firmware anyone writes to it over USB. Locking changes
that for good:

- You make a **key**: a small file that only you have.
- You **sign** two release files with it. Signing adds your mark to a file
  without changing what the file does.
- You write the signed files to the unit and restart it once.
- On that restart the chip records your key's fingerprint in itself and
  closes its doors. From then on it runs only firmware signed with your
  key.

Three things to understand before you start:

| | |
| --- | --- |
| **It cannot be undone.** | The chip is changed physically. There is no reset, no factory mode, no way back. |
| **Lose the key and the unit is frozen.** | It keeps working with the firmware it has, and can never take an update. |
| **Anyone with a copy of the key can make firmware your unit will run.** | Keep it offline and private, like a seed. |

The key is **not** your wallet seed and has nothing to do with your coins.
It only decides which firmware your unit accepts.

Time needed: about 30 minutes the first time, about 45 for a P4 of chip
revision 3.2.

## What you need

- Your unit, **already working** with the release firmware, installed as in
  [INSTALL.md](INSTALL.md) steps 1 to 3, and showing the orange **Not provisioned**
  screen at start. Lock a unit only after you have seen it work.
- **A P4: know its chip revision.** It decides which files you use.
  [INSTALL.md](INSTALL.md) shows how to read it before the first install,
  and step 7 below shows it again. Revision **v1.3** and revision **v3.2**
  can be locked. Revision **v3.1** **must not be locked**: the firmware
  is not made for it and stops on it at start (no v3.1 has been tried),
  and on that revision a locked chip cannot switch its flash memory on to
  be written again (the fix, step 7b, exists only from v3.2). A locked
  v3.1 could never be made to work. Any other revision: stop here.
- **No seed in it.** A unit keeps nothing when switched off, so this is
  true of any unit you have just switched off and on again.
- A USB cable that carries data, plugged straight into the computer, not
  through a hub.
- Optional: an offline storage device, to keep a copy of the key.
- A charged unit (M5) or a steady USB port (Waveshare). Power must not drop
  during steps 8 and 9.
- **P4 revision 3.2: its battery out**, from step 7 to step 10. In those
  steps the unit must switch fully off whenever you unplug it, and with the
  battery fitted it does not.
- Three files from the KasSigner 1.1.4 release (next section).

## The release files

Everything comes from one page, the KasSigner 1.1.4 release:

**https://github.com/InKasWeRust/KasSigner/releases/tag/v1.1.4**

Scroll down to **Assets**. The release holds these files:

| File | What it is | Needed to lock? |
| --- | --- | --- |
| `kassigner-1.1.4-esp32s3-secure-bootloader.bin` | The Secure Boot bootloader for the two S3 units, unsigned | **yes**, M5 and Waveshare |
| `kassigner-1.1.4-partition-table.bin` | The flash layout for the two S3 units | **yes**, M5 and Waveshare |
| `kassigner-1.1.4-m5stack.bin` | The firmware for the M5Stack CoreS3 | **yes**, M5 only |
| `kassigner-1.1.4-waveshare-ff.bin` | The firmware for the Waveshare ESP32-S3-Touch-LCD-2 with the fixed-focus camera | **yes**, that Waveshare only |
| `kassigner-1.1.4-waveshare-af.bin` | The firmware for the Waveshare ESP32-S3-Touch-LCD-2 with the autofocus camera | **yes**, that Waveshare only |
| `kassigner-1.1.4-m5stack-full.bin` | Everything in one file, for a first install on a new M5 | no |
| `kassigner-1.1.4-waveshare-ff-full.bin`, `kassigner-1.1.4-waveshare-af-full.bin` | The same for the Waveshare, one for each camera | no |
| `kassigner-1.1.4-esp32p4-secure-bootloader.bin` | The Secure Boot bootloader for the P4 of chip revision 1.3, unsigned | **yes**, P4 revision 1.3 only |
| `kassigner-1.1.4-esp32p4v3-secure-bootloader.bin` | The same for the P4 of chip revision 3.2 | **yes**, P4 revision 3.2 only |
| `kassigner-1.1.4-partition-table-p4-secure.bin` | The flash layout for a locked P4, either revision | **yes**, P4 only |
| `kassigner-1.1.4-p4.bin` | The firmware for the P4 of chip revision 1.3 | **yes**, P4 revision 1.3 only |
| `kassigner-1.1.4-p4v3.bin` | The firmware for the P4 of chip revision 3.2 | **yes**, P4 revision 3.2 only |
| `kassigner-1.1.4-p4-full.bin` | Everything in one file, for a first install on a new P4 of revision 1.3 | no |
| `kassigner-1.1.4-p4v3-full.bin` | The same for a new P4 of revision 3.2 | no |
| `SHA256SUMS` | The SHA-256 of every file the release build makes: all of these but the User Manual, the signed line and its signature | to check the downloads |
| `KasSg114.txt` | That list's signature, made on a KasSigner | to check the list |
| `SIGN.TXT` | The line that was signed. `KasSg114.txt` carries it | no |
| `COPYING`, `THIRD_PARTY_NOTICES` | The licenses | no |
| `kassigner-sdk-1.1.4-web.tar.gz`, `kassigner-sdk-1.1.4-bindings.tar.gz` | The SDK, for people who write apps | no |
| `KasSigner_User_Manual_v1.1.4.pdf` | The User Manual | no |

**Download three files**: the bootloader, the partition table, and the
firmware for your unit.

| Your unit | The three files |
| --- | --- |
| M5Stack CoreS3 | `kassigner-1.1.4-esp32s3-secure-bootloader.bin`, `kassigner-1.1.4-partition-table.bin`, `kassigner-1.1.4-m5stack.bin` |
| Waveshare ESP32-S3-Touch-LCD-2, fixed-focus camera | `kassigner-1.1.4-esp32s3-secure-bootloader.bin`, `kassigner-1.1.4-partition-table.bin`, `kassigner-1.1.4-waveshare-ff.bin` |
| Waveshare ESP32-S3-Touch-LCD-2, autofocus camera | `kassigner-1.1.4-esp32s3-secure-bootloader.bin`, `kassigner-1.1.4-partition-table.bin`, `kassigner-1.1.4-waveshare-af.bin` |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3 | `kassigner-1.1.4-esp32p4-secure-bootloader.bin`, `kassigner-1.1.4-partition-table-p4-secure.bin`, `kassigner-1.1.4-p4.bin` |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2 | `kassigner-1.1.4-esp32p4v3-secure-bootloader.bin`, `kassigner-1.1.4-partition-table-p4-secure.bin`, `kassigner-1.1.4-p4v3.bin` |

The P4's bootloader and partition table are **not** the S3's, and the two
P4 revisions each have their own bootloader and firmware. Each takes only
its own.

Mind the names: the firmware you need is the one **without** `-full`. The
`-full` file is for a first install only and must not be signed or used
here.

**Check them before you use them.** Download `SHA256SUMS` and
`KasSg114.txt` too, and follow [INSTALL.md](INSTALL.md) step 1: it shows
how to check the list's signature and each file's SHA-256 against the list.
Do not sign a file you have not checked.

---

## Step 1. Make a folder and put the files in it

1. On your Desktop, make a new folder named `kassigner-lock`.
2. Copy your three checked release files into it.

Nothing else goes in this folder.

## Step 2. Open a terminal in that folder

A terminal is a window where you type a command and press Enter. Every
command in this guide is typed there. Copy and paste each one exactly as it
is written.

| System | How |
| --- | --- |
| macOS | Open **Finder**. In the menu bar at the top choose **Go**, then **Utilities**. Double-click **Terminal**. In the window that opens, type `cd` and a space, then drag the `kassigner-lock` folder from your Desktop into that window, then press Enter. |
| Windows | Open the `kassigner-lock` folder. Click the address bar at the top, type `powershell`, press Enter. |
| Linux | Right-click inside the `kassigner-lock` folder and choose **Open in Terminal**. |

Check you are in the right place. Type this and press Enter:

| System | Command |
| --- | --- |
| macOS, Linux | `ls` |
| Windows | `dir` |

**You should see** the names of your three files. If not, you are in the
wrong folder: close the window and do this step again.

Keep this window open until the end. If you close it, come back to it with
this step, then run the line marked "every time" in step 3.

## Step 3. Install the tools

The tools are `esptool` and `espsecure`, made by Espressif, the company
that makes the chip. They run on Python, a free program.

**3a. Check that Python is there.**

| System | Command |
| --- | --- |
| macOS, Linux | `python3 --version` |
| Windows | `py --version` |

**You should see** `Python 3.` followed by a number of 7 or more, for
example `Python 3.9.6` or `Python 3.12.4`. Any of those is fine.

If not:

| System | What to do |
| --- | --- |
| macOS | A window may offer to install the "command line developer tools". Accept, wait for it to finish, and run the command again. |
| Windows | Install Python from python.org. In the installer, tick **Add python.exe to PATH**. Close the terminal, open it again (step 2), run the command again. |
| Linux | Install `python3` and `python3-venv` with your system's package manager. |

**3b. Make a private place for the tools**, inside your folder, so nothing
else on the computer is changed. Once only:

| System | Command |
| --- | --- |
| macOS, Linux | `python3 -m venv tools` |
| Windows | `py -m venv tools` |

It prints nothing. A folder named `tools` appears.

**3c. Switch that place on. Every time you open a new terminal:**

| System | Command |
| --- | --- |
| macOS, Linux | `source tools/bin/activate` |
| Windows | `tools\Scripts\Activate.ps1` |

**You should see** `(tools)` at the start of the line you type on.

On Windows, if it answers that running scripts is disabled, run this once
and then the command again:

```
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

**3d. Install the tools.** Once only. This needs the internet. Two
commands, one after the other:

```
python -m pip install --upgrade pip
```

```
python -m pip install esptool==4.13.0
```

**You should see** lines scrolling and, at the end of the second,
`Successfully installed` with `esptool-4.13.0` in the list. Yellow lines
starting `WARNING` about a newer version of pip do not matter.

From now on the commands start with `python`, not `python3` or `py`: with
`(tools)` showing, `python` is the one inside your `tools` folder, on every
system.

**3e. Check them:**

```
python -m esptool version
```

**You should see** `esptool.py v4.13.0` and `4.13.0`.

From here on the computer can be offline. If you have a computer that never
touches the internet, steps 4 to 6 are best done on that one.

**3f. P4 revision 3.2 only: the settings file.** Skip this for every other
unit.

On this board the USB port goes through a small converter chip whose two
control lines also drive the P4's reset and its BOOT line. That is how the
tool restarts the unit by itself. In steps 7 to 10 you put this unit in
download mode with the BOOT button instead, from a full power-off (step 7b
says why), and the tool must leave it as it is. This file changes what the
tool does at the moment it would restart the unit: it only switches both
lines off, at the same instant, and waits a tenth of a second. Nothing
else.

Make the file in the `kassigner-lock` folder. macOS and Linux:

```
printf '[esptool]\ncustom_reset_sequence = U0,0|W0.1\n' > esptool.cfg
```

Windows:

```
Set-Content -Path esptool.cfg -Value "[esptool]","custom_reset_sequence = R0|D0|W0.1"
```

The Windows line is different because the first form works only on macOS
and Linux. It has not been run.

Check that the tool reads it:

```
python -m esptool version
```

**You should see** a line between the two version lines starting
`Loaded custom configuration from`, with the path of your `esptool.cfg`.

The tool reads this file whenever you run it from this folder. Step 10c
says when to delete it.

## Step 4. Make your key

Once in your life, for all your units:

```
python -m espsecure generate_signing_key --version 2 --scheme rsa3072 my-kassigner-key.pem
```

**You should see:**

```
RSA 3072 private key in PEM format written to my-kassigner-key.pem
```

A file named `my-kassigner-key.pem` is now in the folder. That file is your
key.

If you see `Key file my-kassigner-key.pem already exists`, you already made
one. **Do not delete it and make another** unless you are sure no unit was
locked with it.

**Now, before anything else:**

1. Decide where the key will live. It is one small file, and where you keep
   it is your choice.
2. Optional: copy `my-kassigner-key.pem` to an offline storage device and
   keep that device somewhere safe. If this computer's disk fails and there
   is no copy, the key is gone.
3. Never email it, never put it in a cloud folder, never give it to anyone,
   the KasSigner project included. Nobody ever needs it but you.

## Step 5. Sign the two files

**5a. The bootloader.** Use the line for your unit only.

M5Stack CoreS3 and Waveshare ESP32-S3-Touch-LCD-2:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output bootloader-signed.bin kassigner-1.1.4-esp32s3-secure-bootloader.bin
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output bootloader-signed.bin kassigner-1.1.4-esp32p4-secure-bootloader.bin
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output bootloader-signed.bin kassigner-1.1.4-esp32p4v3-secure-bootloader.bin
```

**You should see** lines like these:

```
1 signing key(s) found.
Signed 24576 bytes of data from kassigner-1.1.4-esp32s3-secure-bootloader.bin. Signature sector now has 1 signature blocks.
```

The number of bytes may differ. A line about "Padding data contents" may
come first. Both are normal.

**5b. The firmware.** Use the line for your unit only.

M5Stack CoreS3:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output firmware-signed.bin kassigner-1.1.4-m5stack.bin
```

Waveshare ESP32-S3-Touch-LCD-2 with the fixed-focus camera:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output firmware-signed.bin kassigner-1.1.4-waveshare-ff.bin
```

Waveshare ESP32-S3-Touch-LCD-2 with the autofocus camera:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output firmware-signed.bin kassigner-1.1.4-waveshare-af.bin
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output firmware-signed.bin kassigner-1.1.4-p4.bin
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2:

```
python -m espsecure sign_data --version 2 --keyfile my-kassigner-key.pem --output firmware-signed.bin kassigner-1.1.4-p4v3.bin
```

**You should see** `1 signing key(s) found.` and a `Signed … bytes` line.
A line about "Padding data contents" may come first. That is normal.

Two new files are now in the folder: `bootloader-signed.bin` and
`firmware-signed.bin`. The release files are untouched.

## Step 6. Check both signatures

This proves each file carries a mark made by **your** key.

```
python -m espsecure verify_signature --version 2 --keyfile my-kassigner-key.pem bootloader-signed.bin
```

```
python -m espsecure verify_signature --version 2 --keyfile my-kassigner-key.pem firmware-signed.bin
```

**For each, you should see** this line:

```
Signature block 0 verification successful using the supplied key (RSA).
```

Lines saying `Signature block 1 invalid. Skipping.` and the same for
block 2 are normal: there is one signature, in block 0.

**Stop if you see** `Signature could not be verified with the provided key`
or `Invalid datafile`. Go back to step 5 and sign again.

**Check the signed bootloader's size:**

| System | Command |
| --- | --- |
| macOS, Linux | `ls -l bootloader-signed.bin` |
| Windows | `dir bootloader-signed.bin` |

**You should see** a number in the line. Compare it with your unit's row:

| Unit | Expected | Must not be more than |
| --- | --- | --- |
| M5Stack CoreS3, Waveshare ESP32-S3-Touch-LCD-2 | 28672 | 32768 |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, either revision | 32768 | 40960 |

If it is more than the last column, stop: the file would overwrite what
comes after it on the unit.

## Step 7. Connect the unit and look at it

Nothing is written in this step.

1. Unplug every other USB device that is a board, a serial adapter or a
   3D printer, so the tool finds only your unit.
2. Plug the unit in and switch it on.
3. Run the line for your unit.

M5Stack CoreS3 and Waveshare ESP32-S3-Touch-LCD-2:

```
python -m esptool --chip esp32s3 get_security_info
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3:

```
python -m esptool --chip esp32p4 --no-stub get_security_info
```

**P4 revision 3.2:** with its battery out and the settings file made
(step 3f), do not plug it in as in 2. Put it in download mode with a
**cold start** instead, then run its own line:

1. Take the cable out. Wait until the green light is off, then 5 seconds
   more.
2. Press the **BOOT** button and keep it pressed.
3. Plug the cable in.
4. Release BOOT.

The screen stays black: in download mode the firmware does not start. If
the KasSigner screen comes up, the unit is not in download mode: start
again.

```
python -m esptool --chip esp32p4 --before default_reset --after no_reset --no-stub get_security_info
```

On a P4 of revision 3.2 the first lines must include
`Loaded custom configuration from` and the path of your `esptool.cfg`. If
that line is missing, stop: see step 3f. Note also the last
`Serial port` line before `Chip is ESP32-P4`: it names your unit's port,
and the next steps need it where they say `<port>`. Unplug the unit when
the tool has finished.

**You should see**, among other lines:

- a line starting `Chip is` with `ESP32-S3`, or `ESP32-P4`
- on a P4, a revision in that same line: **v1.3** or **v3.2**, the one
  whose files you have
- `Secure Boot: Disabled`

and **no** mention of `Secure Download Mode`.

That means the tool can talk to your unit, and the unit is not locked yet.

If it cannot connect, put the unit in download mode by hand and run the
command again. Download mode is entered the same way on all three units:

1. Switch the unit off and unplug it.
2. Press the BOOT button and keep it pressed.
3. Plug the USB cable in.
4. Release the BOOT button.

Do not judge by the screen: it does not tell you whether the unit is in
download mode. The tool's answer does.

Where the buttons and the port are:

| Unit | BOOT button | Reset button | USB port to use |
| --- | --- | --- | --- |
| M5Stack CoreS3 | The one close to the USB port | The other one | Its only one |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5 | Of the three buttons in a row, the inner one (PWR is at the board's edge) | The middle one | The one **far** from the green light |
| Waveshare ESP32-S3-Touch-LCD-2 | The one marked **RST**, close to the red light, not the blue | The same one | Its only one |

On the Waveshare ESP32-S3-Touch-LCD-2 one button does both jobs. Wherever
this guide says BOOT or reset, it is the button marked RST: held while you
plug the cable in, it gives download mode; pressed briefly while the unit
is on, it restarts it.

**Stop if you see** `Secure Boot: Enabled` or `Secure Download Mode`: this
unit is already locked, with some key. Do not go on.

**On a P4, the revision decides the files.** v1.3: the revision 1.3 files.
v3.2: the revision 3.2 files and the parts marked **P4 revision 3.2**.
v3.1: stop, do not lock it (see "What you need"). Any other revision: stop.

**Then check that no key is burned in it yet.** `Secure Boot: Disabled` does
not say so: a key can be burned while Secure Boot is off. If the chip already
holds someone else's key and not yours, the lock refuses and burns nothing.
If it holds both, or someone else's key in a block still marked `USER`, the
lock goes ahead. That is why this check comes first.

This line reads the chip's fuses and writes nothing. In it, `<port>` is the
name in the `Serial port` line that `get_security_info` printed just before.

M5Stack CoreS3 and Waveshare ESP32-S3-Touch-LCD-2:

```
python -m espefuse --chip esp32s3 --port <port> summary
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3:

```
python -m espefuse --chip esp32p4 --port <port> summary
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2: cold start, as
above, then

```
python -m espefuse --chip esp32p4 --port <port> --before default_reset summary
```

and unplug the unit when the tool has finished.

In the long list it prints, find the six key blocks, `BLOCK_KEY0` to
`BLOCK_KEY5`. In each, the purpose must be `USER` and the value nothing but
zeros.

**Stop if** any of the six has another purpose, or anything but zeros in its
value, question marks included: a key may be burned in this unit already. If
you did not burn it yourself, do not lock the unit and do not trust it with
a seed.

The tool does not restart the unit when it finishes: the screen can stay on
but frozen, or be dark. Press the reset button.

## Step 7b. P4 revision 3.2 only: the flash fuse

Skip this step for every other unit.

**This step cannot be undone, but on its own it changes nothing in daily
use.** Step 7c shows it.

Why it is needed: on this chip revision the chip leaves its flash memory
switched off in download mode, and the tool switches it on. On a locked
unit the tool is no longer allowed to, so a locked unit could never take an
update. This fuse makes the chip switch the flash on by itself in download
mode. The release bootloader does not burn it, so you burn it here, before
the lock.

It comes with a known fault of this chip revision (Espressif's errata
ROM-816): the chip's own switch-on must not run twice between two full
power-offs, or the chip can freeze. A freeze damages nothing, and
unplugging clears it. That is why, from here to step 10, each tool line
starts from a cold start and ends with unplugging.

Cold start (as in step 7), then, with your port from step 7:

```
python -m espefuse --chip esp32p4 --port <port> --before default_reset burn_efuse DOWNLOAD_MODE_XPD_ON 1
```

It stops and asks before burning. **Before you type anything, check:**

- `Loading eFuses for ESP32-P4 v3.2...`
- under `The efuses to burn:`, the lines `from BLOCK0` and
  `- DOWNLOAD_MODE_XPD_ON`
- `- 'DOWNLOAD_MODE_XPD_ON' (Set this bit to power on XPD in download mode) 0b0 -> 0b1`
- `This is an irreversible operation!` and
  `Type 'BURN' (all capitals) to continue.`

If all four are there and no line starts with `WARNING`, type `BURN` and
press Enter. If anything differs, type anything else and press Enter: it
says `Aborting.`, burns nothing, and you stop there.

**You should see**, after `BURN`, a line starting `BURN BLOCK0` that says
`OK`, then `Reading updated efuses...`, `Checking efuses...` and
`Successful`.

Unplug. This full power-off is the one Espressif asks for after burning
this fuse.

## Step 7c. P4 revision 3.2 only: two checks

Nothing is written in this step.

**First, a normal start.** With the cable out, wait until the green light
is off and 5 seconds more, then plug it in without pressing anything.

**You should see** the unit start as before: the same hash,
`eFuse: Secure Boot off` and `Not provisioned` in orange. The fuse changed
nothing in daily use. Unplug.

**Second, the chip now switches its flash on by itself.** Cold start, then:

```
python -m esptool --chip esp32p4 --port <port> --before default_reset --after no_reset --no-stub flash_id
```

**You should see:**

- the `Loaded custom configuration from` line
- `Chip is ESP32-P4 (revision v3.2)`
- `Manufacturer:` and `Device:` with values that are **not** `ff` and
  `ffff`
- `Detected flash size: 16MB`
- `Staying in bootloader.`
- **no** `WARNING: Failed to communicate with the flash chip`

With the fuse burned, the tool no longer switches the flash on itself on
this revision. A flash that answers was switched on by the chip, which is
what a locked unit needs for updates.

**Stop if** the warning shows, or the values are `ff` and `ffff`. Nothing
is locked, and the unit still starts normally.

Unplug.

## Step 8. Write the files

This step writes the three files and leaves the unit waiting. The lock happens
at its next start, normally step 9. If something restarts it before, it can
lock then, with your key. **So before you run this, be sure of two things:
step 6 showed `verification successful` for both files, and your key is where
you keep it.**

One command, on one line. `--after no_reset` is what makes the unit wait:
do not remove it.

M5Stack CoreS3 and Waveshare ESP32-S3-Touch-LCD-2:

```
python -m esptool --chip esp32s3 --after no_reset write_flash 0x0 bootloader-signed.bin 0x8000 kassigner-1.1.4-partition-table.bin 0x10000 firmware-signed.bin
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3:

```
python -m esptool --chip esp32p4 --no-stub --after no_reset write_flash 0x2000 bootloader-signed.bin 0xC000 kassigner-1.1.4-partition-table-p4-secure.bin 0x10000 firmware-signed.bin
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2, after a cold
start:

```
python -m esptool --chip esp32p4 --port <port> --before default_reset --after no_reset --no-stub write_flash 0x2000 bootloader-signed.bin 0xC000 kassigner-1.1.4-partition-table-p4-secure.bin 0x10000 firmware-signed.bin
```

The three numbers (`0x0`, `0x8000`, `0x10000`, or the P4's `0x2000`,
`0xC000`, `0x10000`) are the places in the unit's memory where each file
goes. They are different for the two chips. Use your unit's line as it is.

How long it takes depends on the unit. On the P4 the firmware alone takes
about two minutes. Let it finish.

**You should see**, three times, one for each file, a line starting
`Wrote` and then `Hash of data verified.` The last two lines are
`Leaving...` and `Staying in bootloader.`

A line saying `WARNING: In case of failure, please set a specific
--flash_size.` near the start is normal.

**Stop if** the write fails, loses the connection or does not show
`Hash of data verified` three times. Run this step's line again. If the tool
cannot connect, put the unit in download mode by hand (step 7) and run the
line again. If the unit starts and says **Verified OK**, all three files had
arrived and it is locked with your key: go to step 10. P4 revision 3.2:
unplug, cold start, and run this step's line again.

P4 revision 3.2: the first lines also include the
`Loaded custom configuration from` line.

Whatever the unit's screen shows now, leave it. The unit is waiting.

## Step 9. The restart that locks the unit

**This is the one step that cannot be undone.** Read the list first.

- [ ] Step 6 showed `verification successful` for **both** files.
- [ ] Step 8 showed `Hash of data verified` **three** times.
- [ ] P4 revision 3.2: step 7c showed the flash answering, with no warning.
- [ ] You know where your key is kept.
- [ ] The unit is charged or on a steady USB port, and nobody will unplug
      it in the next minute.

If every box is ticked, restart the unit:

| Unit | How |
| --- | --- |
| M5Stack CoreS3 | Press the reset button once, briefly: the one that is **not** close to the USB port. |
| Waveshare ESP32-S3-Touch-LCD-2 | Press the button marked RST once, briefly. |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3 | Press the reset button once, briefly: the **middle** one. |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2 | Take the cable out, wait until the green light is off and 5 seconds more, then plug it in without pressing anything. |

Then **do not touch it**. Do not unplug it, do not press anything, until
the screen comes on. It takes a few seconds.

**You should see** the unit start, and its verification screen say
**Verified OK**, in teal, with the firmware's hash.

That is it: the unit is locked with your key. If it says **Check your keys**
instead, see "If the unit says Check your keys".

## Step 10. Check the lock

**10a. On the unit.** The hash on the verification screen shows the first 8
and the last 8 characters of the firmware's SHA-256. Compare them with the
line for your unit's firmware file (`kassigner-1.1.4-m5stack.bin`,
`kassigner-1.1.4-waveshare-ff.bin`, `kassigner-1.1.4-waveshare-af.bin`,
`kassigner-1.1.4-p4.bin` or `kassigner-1.1.4-p4v3.bin`) in the
release's `SHA256SUMS`. They must match. Signing does not change this hash.

**10b. From the computer.** M5 and Waveshare S3: put the unit in download
mode by hand (as in step 7). P4 revision 1.3: no need; the tool reaches it
by itself. P4 revision 3.2: a cold start, as in step 7. Then the line for
your unit below. **Use the line for your unit only.**

M5Stack CoreS3 and Waveshare ESP32-S3-Touch-LCD-2:

```
python -m esptool --chip esp32s3 get_security_info
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3:

```
python -m esptool --chip esp32p4 --no-stub get_security_info
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2: cold start, then

```
python -m esptool --chip esp32p4 --port <port> --before default_reset --after no_reset --no-stub get_security_info
```

with the `Loaded custom configuration from` line among the first. Its last
line is `Staying in bootloader.`: unplug, then plug in again without
pressing anything.

**You should see** a `Chip is` line ending `in Secure Download Mode` and
the line `Secure Boot: Enabled`. This is what a locked P4 printed, and what
each line means:

| Line | Meaning |
| --- | --- |
| `Chip is ESP32-P4 in Secure Download Mode` | The chip only takes writes now. It cannot be read or reconfigured over USB. |
| `BLOCK_KEY0 - SECURE_BOOT_DIGEST0` | Your key's fingerprint is recorded in the chip. |
| `Secure Boot: Enabled` | The chip runs only what your key signed. |
| `Secure Boot Key1 is Revoked`, `Secure Boot Key2 is Revoked` | The two spare places for a key are closed. No other key can ever be added. |
| `Flash Encryption: Disabled` | As intended. KasSigner does not use it. |
| `JTAG: Permanently Disabled` | The chip's debug port is closed. |

**Is that fingerprint your key's?** The tool cannot show it once the chip is
locked. The unit itself is the proof: at every start the chip checks the
bootloader you signed against the recorded fingerprint, and starts only if
they match, so a unit that reaches **Verified OK** holds your key's. That no
other key was there is what step 7 showed, before you began, with its check
of the six key blocks. `Secure Boot: Disabled` alone does not say it: a key
can be burned while Secure Boot is off.

The tool's last line is `Hard resetting via RTS pin...`: it restarts the
unit, which starts normally again. If yours does not, press its reset
button. (P4 revision 3.2: see its line above.)

**10c. Tidy up.**

1. Delete `my-kassigner-key.pem` from the `kassigner-lock` folder **only
   after** you have seen it in the place where you keep it.
2. Keep `bootloader-signed.bin`. You may need it again (see "If the screen
   stays black").
3. Write down, on paper, which units you locked with this key.
4. P4 revision 3.2: delete `esptool.cfg` from the folder. It was for the
   lock only: updates do without it (see "Updating a locked unit"). The
   battery can go back in.

---

## If a command seems stuck, or you ran the wrong unit's line

Nothing is harmed. `get_security_info` only asks the chip a question.

- If the tool keeps printing `Connecting...` with rows of dots, or lists
  ports that are not your unit (`debug-console`, the name of a headset),
  press **Ctrl+C** (hold the Control key and press C). It stops and gives
  you the line to type on again.
- If you see `This chip is ESP32-P4, not ESP32-S3. Wrong --chip argument?`
  (or the other way round), you used the other unit's line. The message
  itself is good news: the unit answered, so it **is** in download mode.
  Press Ctrl+C if the tool is still going, then run your unit's line.
- To leave download mode, press the unit's reset button. P4 revision 3.2
  during the lock: unplug it instead.
- P4 revision 3.2, after the flash fuse: if the tool stops in the middle,
  or answers nothing at all, the chip may have frozen (step 7b). During an
  update, run the same line again first: the tool restarts the unit by
  itself. Only if it still does not answer, power the unit off fully
  (unplug it, and take the battery out if one is fitted), start it
  normally and run the line again. During the lock itself, do as step 7b
  says: unplug, cold start, and run the same line again.

## If the screen stays black after step 9

With a lock in progress the unit prints no messages, so a black screen is
all it can show. Do not panic and do not keep pressing reset. Find out what
state it is in:

1. M5 and Waveshare S3: put the unit in download mode by hand (as in
   step 7). P4 revision 1.3: no need; the tool reaches it by itself even
   when its screen is black. P4 revision 3.2: battery out, `esptool.cfg`
   in the folder (make it again as in step 3f if you deleted it), and a
   cold start.
2. Run the line from step 7 for your unit, or for a P4 of revision 3.2 the
   line from step 10b.

| What it says | What happened | What to do |
| --- | --- | --- |
| `Secure Boot: Disabled` | Nothing was locked. The chip refused because the two files were not both signed with the same key, one was written wrongly, or someone else's key is already in the chip. | Look at the six key blocks again, as in step 7. If a key you did not burn is there, stop: do not trust the unit. If not, start again from step 5. Nothing is lost. |
| `Secure Boot: Enabled` and `Secure Download Mode` | The unit is locked with your key, but what is in it does not start. | Write your signed files again with the command in "Updating a locked unit", adding the bootloader and the table: see below. |

To write all three files again to a **locked** unit, M5 or Waveshare S3:

```
python -m esptool --chip esp32s3 --no-stub write_flash 0x0 bootloader-signed.bin 0x8000 kassigner-1.1.4-partition-table.bin 0x10000 firmware-signed.bin
```

P4, chip revision 1.3:

```
python -m esptool --chip esp32p4 --no-stub write_flash 0x2000 bootloader-signed.bin 0xC000 kassigner-1.1.4-partition-table-p4-secure.bin 0x10000 firmware-signed.bin
```

P4, chip revision 3.2, with the settings file and after a cold start:

```
python -m esptool --chip esp32p4 --port <port> --before default_reset --after no_reset --no-stub write_flash 0x2000 bootloader-signed.bin 0xC000 kassigner-1.1.4-partition-table-p4-secure.bin 0x10000 firmware-signed.bin
```

then press reset (P4 revision 3.2: unplug, and plug in again without
pressing anything). A locked unit always comes back with files signed by its
own key. That is why the key must never be lost.

## If the unit says Check your keys

The unit is locked, but it trusts more than one key: the line above says
`eFuse: 2 keys trusted`, or 3. It runs firmware signed with any of them.

- **You burned a spare key of your own.** Nothing is wrong. Keep every key as
  safe as the first.
- **You burned only one**, as this guide does. Someone burned theirs together
  with yours before the unit was locked, and can sign firmware it will run. It
  cannot be taken out. Do not trust the unit with a seed.

## Updating a locked unit

When a new release comes out:

1. Download and check the new firmware file for your unit, as in
   [INSTALL.md](INSTALL.md) step 1. Put it in the `kassigner-lock` folder.
2. Put your key back in the folder from where you keep it.
3. Open the terminal there (step 2) and switch the tools on (step 3c).
4. Sign it, as in step 5b, with the new file's name. Check it, as in
   step 6.
5. M5 and Waveshare S3: put the unit in download mode by hand (as in
   step 7). P4: no need, leave it switched on and plugged in; the tool
   gets it there by itself. P4 revision 3.2: the same, with the battery in
   or out, but `esptool.cfg` must **not** be in the folder: delete it if it
   is (step 10c), and check that `python -m esptool version` shows no
   `Loaded custom configuration` line.
6. Write it. M5 or Waveshare S3:

```
python -m esptool --chip esp32s3 --no-stub write_flash 0x10000 firmware-signed.bin
```

P4, chip revision 1.3:

```
python -m esptool --chip esp32p4 --no-stub write_flash 0x10000 firmware-signed.bin
```

P4, chip revision 3.2:

```
python -m esptool --chip esp32p4 --connect-attempts 1 --no-stub write_flash 0x10000 firmware-signed.bin
```

`--connect-attempts 1` makes the tool take the unit into download mode
once per run, instead of trying up to seven times. If the tool ever stops
answering on this unit, see "If a command seems stuck".

7. If the unit does not start by itself when the write ends, press its
   reset button. **You should see** Verified OK and the new firmware's
   hash.
8. Remove the key from the folder again.

Three things are different on a locked unit, all normal:

- The tool does **not** say `Hash of data verified`. A locked chip does not
  let the computer read back what it wrote. The unit's own screen is the
  proof.
- A line saying `WARNING: Security features enabled, so not changing any
  flash settings.`
- Only firmware signed with **your** key starts. The release's `-full`
  file, or any unsigned file, gives a black screen. Writing your signed
  file again fixes it. After a `-full` file, write all three files again, as
  in "If the screen stays black after step 9": it replaced the bootloader too.

How long the write takes, on a locked unit:

| Unit | 1.2 MB of firmware |
| --- | --- |
| M5Stack CoreS3 | about 18 seconds |
| Waveshare ESP32-S3-Touch-LCD-2 | about 21 seconds |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, either revision | about 2 minutes |

## If you lose the key, or think someone copied it

| | |
| --- | --- |
| **Lost** | The unit keeps working with its present firmware and can never be updated. There is no recovery and nobody can help, the project included. |
| **Copied** | Whoever has it can write firmware your unit will accept, if they also have the unit in their hands. Treat the unit as no longer trustworthy for a seed. The key cannot be changed on a locked unit. |

## The P4

The Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5 comes with two chip revisions,
1.3 and 3.2, each with its own bootloader and firmware file.

### Chip revision 1.3

The first P4 was locked with this guide on 15 November 2026: a Waveshare
ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision v1.3. What that run showed:

| What | Result |
| --- | --- |
| The tool finds the unit by itself and reads `Chip is ESP32-P4 (revision v1.3)` | yes |
| The signed bootloader's size | 32768, as expected |
| Writing with `--no-stub` | Works, and says `Hash of data verified.` for each of the three files |
| The firmware's write | About two minutes |
| The first restart | The unit locked and started |
| The verification screen | **Verified OK** |
| Step 10b on the locked unit | Secure Download Mode, Secure Boot enabled, one key recorded, the two spare places revoked, JTAG disabled |
| Updating the locked unit with signed firmware | Works. With the unit switched on and showing Home, the tool connected by itself, no button pressed. |
| Unsigned firmware on the locked unit | **Refused**: black screen, the unit does not start. |
| Signed firmware written again | The unit starts again, Verified OK. The tool connected by itself to the black unit, no button pressed. |
| Long writes to the locked unit | Three of about 114 seconds each, none dropped. |
| Download mode by hand | The inner button held while plugging in, battery out: checked on 13 December, the tool answering without restarting the unit |

Every step of this guide has been run on a P4 of revision 1.3, but for step 7's
check of the key blocks.

### Chip revision 3.2

The first P4 of revision 3.2 was locked with this guide on 13 December
2026, battery out, on macOS. What that run showed:

| What | Result |
| --- | --- |
| A cold start with the BOOT button, and the tool with the settings file, reading `Chip is ESP32-P4 (revision v3.2)` | yes |
| The flash fuse (step 7b) | Burned and read back; the unit then started as before |
| The flash answering with the fuse burned (step 7c) | yes, `Detected flash size: 16MB` |
| The signed bootloader's size | 32768, as expected |
| Writing with `--no-stub` | Works, and says `Hash of data verified.` for each of the three files |
| The firmware's write | About two minutes |
| The first restart | The unit locked and started |
| The verification screen | **Verified OK** |
| Step 10b on the locked unit | Secure Download Mode, Secure Boot enabled, one key recorded, the two spare places revoked, JTAG disabled |
| Updating the locked unit with signed firmware, with the BOOT button and the settings file | Works, Verified OK |
| Updating the locked unit with signed firmware the simple way, the tool restarting it by itself | Works, Verified OK |
| Two tool sessions in a row without a power-off, the simple way | No fault seen, with the battery out and with it fitted |
| Unsigned firmware on the locked unit | **Refused**: black screen, the unit does not start. |
| Steps 7 to 9 the simple way, without the settings file | Not run: the lock was done only as written above |

The differences between the units, all already in the steps above:

| | S3 units | P4, revision 1.3 | P4, revision 3.2 |
| --- | --- | --- | --- |
| `--chip` | `esp32s3` | `esp32p4`, with `--no-stub` | the same |
| Chip revision | any | v1.3 | v3.2, never v3.1 |
| Bootloader file | `…-esp32s3-secure-bootloader.bin` | `…-esp32p4-secure-bootloader.bin` | `…-esp32p4v3-secure-bootloader.bin` |
| Table file | `…-partition-table.bin` | `…-partition-table-p4-secure.bin` | the same |
| Firmware file | `…-m5stack.bin`, `…-waveshare-ff.bin`, `…-waveshare-af.bin` | `…-p4.bin` | `…-p4v3.bin` |
| Places in the write command | `0x0`, `0x8000`, `0x10000` | `0x2000`, `0xC000`, `0x10000` | the same |
| Signed bootloader's size | 28672 expected, 32768 at most | 32768 expected, 40960 at most | the same |
| Extra steps | none | none | 3f (the settings file), 7b (the flash fuse), 7c (two checks) |
| Download mode in steps 7 to 10 | step 7: the tool, or by hand when it cannot; step 10b: by hand | the tool gets it there | by hand: a cold start, battery out, with the settings file |
| Download mode for updates | by hand | the tool gets it there | the tool gets it there, without the settings file |

## Every command in this guide, and what it does

| Command | What it does | Touches your key? | Touches the unit? |
| --- | --- | --- | --- |
| `python3 -m venv tools` | Makes a private folder for the tools | no | no |
| `python -m pip install esptool==4.13.0` | Downloads Espressif's tools into it | no | no |
| `python -m espsecure generate_signing_key` | Makes your key file | makes it | no |
| `python -m espsecure sign_data` | Adds your key's mark to a copy of a file | reads it | no |
| `python -m espsecure verify_signature` | Checks a file's mark against your key | reads it | no |
| `python -m esptool get_security_info` | Asks the chip whether it is locked | no | reads |
| `python -m espefuse summary` | Reads the chip's fuses, the key blocks among them | no | reads |
| `python -m esptool flash_id` | Asks the flash memory its name and size | no | reads |
| `python -m espefuse burn_efuse` | Burns one fuse in the chip, for good (P4 revision 3.2, step 7b) | no | writes, permanently |
| `python -m esptool write_flash` | Writes files to the unit | no | writes |

Nothing here is KasSigner's own program. Every command is Espressif's.
