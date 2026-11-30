# TryHackMe: Management Wants a Word — Writeup

**Event:** Hacker Holidays · The Byte Lotus Hotel · Day 14 · Forensics
**Completed:** 2026-11-30 · Offline triage (KAPE collection zip), no target machine

## Scenario

A guest laptop was left behind in Room 214 after an early checkout. It was registered to "Vera". IT took a KAPE triage before wiping it. Somewhere in the artifacts is a password she never meant to leave behind, and it unlocks something she kept quiet.

## Evidence

The zip `management-wants-a-word-forensics-hh-day-14.zip` contains a KAPE `C:\` tree. These are the files that mattered:

| Artifact | Path |
|---|---|
| Registry hives | `Windows/System32/config/{SAM,SYSTEM,SECURITY}` |
| DPAPI master key | `Users/vera/AppData/Roaming/Microsoft/Protect/S-1-5-21-2529683458-431225740-1723070931-1000/c90719ef-...` |
| Chrome key | `Users/vera/AppData/Local/Google/Chrome For Testing/User Data/Local State` |
| Chrome saved logins | `.../User Data/Default/Login Data` |
| Unknown blob | `Users/vera/Documents/backup` (100 MB, `file` → `data`) |

Two things stood out right away. A 100 MB file of exactly round size with no file signature is the classic look of an encrypted container, and the user is named *Vera*, which points to VeraCrypt. Chrome passwords are protected by DPAPI, so getting into them needs Vera's Windows password.

Tools: `impacket` (secretsdump, dpapi), `pycryptodome`, `cryptography`, `pyfatfs`, `poppler-utils`.

```bash
pip install --break-system-packages impacket regipy pycryptodome pyfatfs
```

---

## Step 1: Pull the user's password from the registry (LSA secrets)

```bash
cd KAPE/C
secretsdump.py -sam Windows/System32/config/SAM \
               -system Windows/System32/config/SYSTEM \
               -security Windows/System32/config/SECURITY LOCAL
```

Relevant output:

```
vera:1000:aad3b435b51404eeaad3b435b51404ee:1241186a4aac4f34f4bf7ace71b396a8:::
[*] DefaultPassword
(Unknown User):minivera
```

`DefaultPassword` is the **Winlogon autologon** secret, which Windows keeps in LSA secrets in recoverable form. No cracking was needed: Vera's password is **`minivera`**. The Administrator account has the same NT hash as vera, so it's a reused password.

## Step 2: Decrypt the DPAPI master key

The SID comes from the `Protect` folder name, and the key GUID is the file name (also listed in `Preferred`).

```bash
cd ../Users/vera
dpapi.py masterkey \
  -file AppData/Roaming/Microsoft/Protect/S-1-5-21-2529683458-431225740-1723070931-1000/c90719ef-5b98-474e-b934-136d606a702a \
  -sid S-1-5-21-2529683458-431225740-1723070931-1000 \
  -password minivera
```

```
Decrypted key: 0x5e5715ec9b6df5a86e97902692a66d28e691f05d5bc1e04d0159cfe960e94c978c07e5004a0179d3a96df2468885a28175b0b02cc064445f116a752d2b3e9d40
```

## Step 3: Decrypt Chrome's saved login

Chrome's decryption works in two layers:

1. `Local State` → `os_crypt.encrypted_key` is Base64. Remove the `DPAPI` prefix (5 bytes) and DPAPI-decrypt what's left with the master key. The result is the 32-byte AES key.
2. Each `password_value` in `Login Data` is `v10` + 12-byte nonce + ciphertext + 16-byte GCM tag, encrypted with AES-256-GCM.

Read the login row:

```bash
python3 -c "import sqlite3;c=sqlite3.connect('AppData/Local/Google/Chrome For Testing/User Data/Default/Login Data');print(c.execute('select origin_url,username_value,hex(password_value) from logins').fetchall())"
```

```
http://bytelotus.thm:8080/ | VeraSecretVault | 763130C88A72...
```

Decrypt it:

```python
# dec.py <masterkey_hex> <Local State path> <password_value_hex>
import json, base64, sys
from impacket.dpapi import DPAPI_BLOB
from Crypto.Cipher import AES

mk  = bytes.fromhex(sys.argv[1])
ls  = json.load(open(sys.argv[2]))
key = DPAPI_BLOB(base64.b64decode(ls['os_crypt']['encrypted_key'])[5:]).decrypt(mk)

ct = bytes.fromhex(sys.argv[3])
iv, c, tag = ct[3:15], ct[15:-16], ct[-16:]
print(AES.new(key, AES.MODE_GCM, iv).decrypt_and_verify(c, tag))
```

```
b'Wh4t1sV3raD0inG0nTh1sH0st'
```

The username **`VeraSecretVault`** is the clue that this password belongs to the vault.

## Step 4: Open the VeraCrypt container (`Documents/backup`)

VeraCrypt has no plaintext magic bytes, so the only way to identify a volume is to try a password. The standard header layout is:

- bytes `0–63`: salt
- bytes `64–511`: encrypted header. The default is a PBKDF2-HMAC-SHA512 key (500,000 iterations) with AES-XTS, data unit 0. A correct decrypt starts with `VERA`.

```python
# vc.py <container> <password>: test the header, save the decrypted header
import hashlib, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
d = open(sys.argv[1], 'rb').read(512)
salt, enc = d[:64], d[64:512]
k   = hashlib.pbkdf2_hmac('sha512', sys.argv[2].encode(), salt, 500000, 64)
dec = Cipher(algorithms.AES(k), modes.XTS(b'\0'*16)).decryptor().update(enc)
print(dec[:4])                      # b'VERA'
open('hdr.bin', 'wb').write(dec)
```

The first attempt (SHA-512, AES) returned `VERA`. Next, decrypt the data area. The decrypted header holds the data offset and size at bytes `44–60` (big-endian) and the master keys at `192–256`. Each 512-byte sector is decrypted with AES-XTS, using the sector's absolute index as the tweak.

```python
# vc2.py <container>: write the decrypted volume to vol.img
import struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
h = open('hdr.bin', 'rb').read()
off, size = struct.unpack('>QQ', h[44:60]); key = h[192:256]
f = open(sys.argv[1], 'rb'); f.seek(off); out = open('vol.img', 'wb')
for i in range(size // 512):
    n = off // 512 + i
    out.write(Cipher(algorithms.AES(key), modes.XTS(n.to_bytes(16, 'little')))
              .decryptor().update(f.read(512)))
```

```
$ file vol.img
vol.img: DOS/MBR boot sector ... FAT (32 bit) ...
```

> On a Kali box with VeraCrypt installed, the same result comes from:
> `veracrypt --text --mount backup /mnt/vera --password='Wh4t1sV3raD0inG0nTh1sH0st' --pim=0 --keyfiles="" --protect-hidden=no`

## Step 5: Look through the volume

```python
from pyfatfs.PyFatFS import PyFatFS
f = PyFatFS('vol.img')
for p in f.walk.files('/'): print(p, f.getsize(p))
```

```
/secret_financial_documents/important_invoice_byte_lotus.pdf   26747
/secret_financial_documents/transactions_q3.csv                  427
```

The CSV has one odd row:

```
2026-07-12,TXN-10531,Internal Adjustment,Image asset correction,0.00,Archived
```

"Image asset correction" points to the invoice PDF, which is a single embedded raster image. Running `strings` finds nothing, so render the page:

```bash
pdftoppm -png -r 300 important_invoice_byte_lotus.pdf inv
```

The flag is the description of line item 1 on the rendered invoice: `Flag: THM{...}`.

## Flag

| Question | Answer |
|---|---|
| What is the flag? | `THM{1t_w4s_V3r4_A11_AlOng?!}` |

---

## Chain summary

```
SAM/SYSTEM/SECURITY ─secretsdump─▶ DefaultPassword = minivera
        │
        ▼
DPAPI master key (SID + password) ─▶ Chrome Local State AES key
        │
        ▼
Chrome Login Data ─▶ VeraSecretVault : Wh4t1sV3raD0inG0nTh1sH0st
        │
        ▼
Documents/backup (VeraCrypt) ─▶ FAT32 ─▶ invoice PDF (image) ─▶ flag
```

## Takeaways

- **Check LSA secrets before trying to crack.** `DefaultPassword` from autologon gives a plaintext password, which skips the NT-hash cracking step completely.
- **Offline DPAPI works when you have the password.** The user's password plus SID decrypts the master key, and everything that user protected with DPAPI opens up: Chrome, Credential Manager, Wi-Fi keys and so on.
- **Chrome v80+ uses two layers:** DPAPI protects the per-profile AES key, and that key protects each password with AES-GCM (`v10` prefix). Newer builds use `v20` with app-bound encryption, but this profile used `v10`.
- **A large, round-sized file with high entropy and no magic bytes** is very likely an encrypted container. The only reliable test is trying the header with a candidate password.
- **VeraCrypt can be decrypted without the VeraCrypt app.** With the default PBKDF2-SHA512 and AES-XTS settings, a few lines of Python decrypt the header and volume. That's handy on a box where you can't mount anything.
- **Flags inside images:** `strings` won't find them, so render the page and read it at high resolution. Watch for look-alike characters such as `O`/`0` and `l`/`1`.
