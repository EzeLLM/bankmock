# MyDos Wireshark kit

Everything the class needs to read MyDos traffic in Wireshark: a protocol
dissector and a ready-made colour/filter profile.

## Files

| File | What it is |
|---|---|
| `mydos.lua` | The MyDos dissector. Decodes the `application/mydos+json` body and labels every field in the notes' notation, with expert warnings for each weakness. |
| `profile/MyDos/colorfilters` | Colouring rules: plaintext credentials red, weak crypto orange, anonymous DH yellow, secure levels green. |
| `profile/MyDos/dfilter_buttons` | Filter-button toolbar: one button per level (L0–L7), plus Handshakes, Transfers, Passcodes, Errors, TLS. |
| `profile/MyDos/preferences` | Treats the dev ports as HTTP, sets the TLS key-log path for L7, adds Level/Op columns. |

## Install the dissector

**Option A — per capture (no install):**

```sh
tshark -X lua_script:wireshark/mydos.lua -r capture.pcapng -Y mydos -V
```

**Option B — always on:** copy `mydos.lua` into Wireshark's *Personal Lua
Plugins* folder (Help ▸ About Wireshark ▸ Folders), then restart Wireshark.

- macOS: `~/.local/lib/wireshark/plugins/` (or `~/.config/wireshark/plugins/`)
- Linux: `~/.local/lib/wireshark/plugins/`

## Install the profile

Copy the `profile/MyDos` folder into Wireshark's *Personal configuration*
folder under `profiles/`:

```sh
# macOS / Linux
mkdir -p ~/.config/wireshark/profiles
cp -r wireshark/profile/MyDos ~/.config/wireshark/profiles/
```

Then in Wireshark switch to it: **bottom-right status bar ▸ Profile ▸ MyDos**,
or Edit ▸ Configuration Profiles ▸ MyDos.

Before the L7 demo, edit `preferences` and set `tls.keylog_file:` to the path
the server writes (start the bank with `NODE_OPTIONS=--tls-keylog=...` or export
`SSLKEYLOGFILE`). Wireshark then decrypts the TLS 1.3 session.

## Capturing on the Mac

Oscar→bank and the Mac's own browser both use loopback, so capture **lo0** as
well as **en0**:

```sh
# merge a Wi-Fi and a loopback capture, or capture both interfaces at once
sudo tcpdump -i lo0 -i en0 -w mydos.pcapng
```

## What the dissector shows

Open any `/api/rpc` packet and expand **MyDos Bank Protocol**:

- **Security level** and its name (Plaintext … TLS 1.3).
- **L0** — the passcode in the clear, flagged *Credential sent in cleartext*.
- **L1** — the Vigenère ciphertext, flagged *key is shipped in the app bundle*.
- **L2** — the ciphertext split into labelled blocks; identical blocks are
  marked `<-- repeats block N` and flagged as the ECB leak.
- **L3** — IV present, no MAC: flagged *encryption without a MAC is malleable*.
- **L4** — seq, timestamp (with skew vs. your clock), nonce, IV, MAC. CRC32 as
  the MAC is flagged *forgeable, not cryptographic*.
- **L5** — the DH handshake with `p`, `g`, `YA`, nonces, and the **bit size of
  p** (a 40-bit group is flagged *discrete log is feasible*; every anonymous DH
  is flagged *no entity authentication, MITM possible*).
- **L6/L7** — STS signatures and certificate subject/serial/issuer.
- **Errors** — the server's `MAC_FAIL`, `REPLAY`, `BAD_CERT`, … echoed back.

Filter examples: `mydos.level==5`, `mydos.passcode`, `mydos.dh.pbits < 512`,
`mydos.error.code`, `mydos.op=="transfer"`.
