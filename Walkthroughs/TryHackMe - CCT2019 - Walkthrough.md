# TryHackMe: CCT2019 — Walkthrough

**Origin:** U.S. Navy Cyber Competition Team 2019 Assessment (sponsored by U.S. TENTH Fleet)
**Tasks:** pcap1, re3, for1, crypto1 (a/b/c)

| Task | Answer |
|---|---|
| pcap1 | `CCT{h3's_a_pc@p_w1z@rd_th3re_h4s_g0t_to_6e_a_7w1st}` |
| re3 | `31C02DCFDE2FCF727016E2A7054B6DA5` |
| for1 | `CCT{Well_that_wasn't_such_a_chore_now_was_it?}` |
| crypto1a | `CCT{Actu411y_a_w@rmup}` |
| crypto1b | `CCT{th@t_w4s_th4_ea5y_bu770n!}` |
| crypto1c | `CCT{I_see_dead_ciphers_all_the_time}` |

This room has no target machine. Every task is a downloaded file, so I worked each one offline. I did them in the order crypto1 → pcap1 → re3 → for1, and that's the order below.

---

## Task 4 — crypto1

The download was a zip holding `crypto1a.txt` and a password-protected `crypto1a.zip`. Each stage unlocks the next.

### crypto1a — keyboard layout cipher

`crypto1a.txt` looked like this:

```
Ab .aof y.jdbc'g. urp ornkcbi Ja.oap ogxoycygycrb jcld.po ...
```

The periods and apostrophes in the middle of words were the giveaway. A Caesar or simple substitution cipher doesn't turn letters into punctuation, but swapping keyboard layouts does. On a Dvorak keyboard, `.` sits where QWERTY has `e`, and `'` sits where QWERTY has `q`. I mapped each Dvorak character back to the QWERTY key in the same position:

```python
q = "-=qwertyuiop[]asdfghjkl;'zxcvbnm,./_+QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>?"
d = "[]',.pyfgcrl/=aoeuidhtns-;qjkxbmwvz{}\"<>PYFGCRL?+AOEUIDHTNS_:QJKXBMWVZ"
print(open('crypto1a.txt').read().translate(str.maketrans(d, q)))
```

The plaintext:

> An easy technique for solving Caesar substitution ciphers will only get you so far because of punctuation symbols. ... can you figure out the key which happens to be the name of the "layout" which created this. Actually, you had better enter it thrice just to be safe (all lower-case if you please).

So the zip password was the layout name typed three times: `dvorakdvorakdvorak`. That opened `crypto1a.zip`, which held the flag plus the next stage.

**Flag:** `CCT{Actu411y_a_w@rmup}`

### crypto1b — rail fence, read bottom up

The advice line on the 1a flag said: *"Don't straddle the fence or you'll end up riding a rail or five. It'll hurt from the bottom up."* That pointed to a **rail fence cipher with 5 rails**, with the zigzag starting on the bottom rail.

Instead of guessing the exact convention, I wrote a small decoder that tries every starting offset in both directions and prints any result containing `" the "`. Starting on the bottom rail (offset 0, reversed) gave clean English:

> Moving right along through a different challenge. ... How about this for a key. The way the goose spells terrific from the 1973 animated movie of Charlotte's Web. I've seen a misspelling in the title of a clip on youtube. At the very least it's four Cs, but it's probably six. All lower case ...

The goose in that movie stutters her words, so the password was a stretched spelling of "terrific" ending in a run of C's. Guessing it by hand would take forever, so I brute-forced the shape `t e+ r+ i+ f+ i+ c+`, with each letter repeated a few times, plus some hyphenated and repeated-word versions. About 15,700 candidates ran in seconds against the ZipCrypto archive:

```
OK 'teerrrriiffiicccccc' -> CCT{th@t_w4s_th4_ea5y_bu770n!}
```

There are the six C's the hint mentioned. (ZipCrypto's password check is weak enough that an almost-right password can sometimes pass it. The flag text decompressed cleanly and passed the CRC check, so I trusted the result.)

**Flag:** `CCT{th@t_w4s_th4_ea5y_bu770n!}`

### crypto1c — run-length encoded binary

`crypto1c.txt` asked *"is it compression, encoding, or encryption?"* and then gave one long string of digits:

```
11122112141311112123131222211121621211124112213221112...
```

Only the digits 1–6 appeared. A run longer than 6 never shows up when you run-length encode the bits of ASCII text, so I read it as **RLE of a bit string**. Each digit is how many times a bit repeats, and the bit flips between 0 and 1 after each run. HINT3 ("start with 0, not 1") settled which bit comes first.

```python
b, cur = '', '0'
for ch in digits:
    b += cur * int(ch)
    cur = '1' if cur == '0' else '0'
print(''.join(chr(int(b[i:i+8], 2)) for i in range(0, len(b), 8)))
```

The bit string divided evenly into bytes and decoded to:

> You've made it this far. You've solved all of the crypto challenges from the basic batch ... here is your flag: CCT{I_see_dead_ciphers_all_the_time}

**Flag:** `CCT{I_see_dead_ciphers_all_the_time}`

---

## Task 1 — pcap1

### Step 1 — It's a USB capture, not a network capture

`capinfos` showed only **20 packets**, encapsulation **USBPcap**, and 2.3 MB of data. Every packet came from one device, `1.7.1`, so this was a file being pulled off a USB device.

The first OUT packet and the last IN packet had the shape of **MTP (Media Transfer Protocol)** containers:

- Frame 1: `10000000 0100 0910 ...` → command container, operation `0x1009` (**GetObject**)
- Frame 2 data: `63382300 0200 0910 ...` → data container with length `0x00233863` = 2,308,195 bytes, followed directly by `PK\x03\x04`
- Frame 20: `0c000000 0300 0120` → response container, `0x2001` OK

That meant one object was transferred, and it was a zip.

**Dead end:** I first pulled the payloads with scapy. It cut the large frames down to 65,508 bytes each, so the rebuilt file came out short. HINT2 warns about exactly this: if the first file isn't recovered whole, later steps fail. I switched to tshark, which keeps the full `usb.capdata`:

```bash
tshark -r pcap2.pcapng -Y "frame.number>=2 && frame.number<=19" \
       -T fields -e usb.capdata > capdata.hex
```

Then I joined the hex and removed the 12-byte MTP container header:

```python
d = b''.join(bytes.fromhex(l.strip().replace(':','')) for l in open('capdata.hex') if l.strip())
assert int.from_bytes(d[:4], 'little') == len(d)   # 2,308,195 — whole object recovered
open('out.zip','wb').write(d[12:])
```

The container length matched the bytes I had exactly. The zip held `pcap_chal.pcap`, and `capinfos` reported **4,588 packets**, the number HINT2 says to expect.

### Step 2 — Finding the story in the second pcap

Most of the protocol hierarchy was ordinary browsing (TLS, OCSP, DNS). Three things stood out:

1. **IRC on 6667.** The login used `PASS RedRoverRedRover$$` and `NICK zoobah`. The MOTD said *"Welcome to the CCT Test Server for the PCAP assessment!"* I took the password as a red herring.
2. **ICMP: 1,804 packets.** That's far more than normal ping traffic.
3. **A single TCP stream to `192.168.55.203:4444`** (the Metasploit default port). It sent about 14.5 KB one way and looked like random bytes.

The 4444 stream started with 16 bytes and then high-entropy data, so it was encrypted. I needed a key, so I checked the ICMP traffic next. Most echo payloads were the standard Linux `0x10…0x37` pattern, so I filtered for payloads of any other length:

```bash
tshark -r pcap_chal.pcap -Y "icmp && data.len!=40" -T fields -e frame.number -e ip.src -e data.data
```

That uncovered a chat hidden in the ping payloads:

```
.203: bro, what you up to?
.187: n2mh
.203: you didn't send that thing yet
.187: oh... well, not over this
.187: let's use cryptcat instead
.187: we need to pick a key to use
.203: I know just the one
.203: Angela Bennett uses it to log into the Bethesda Naval Hospital
.187: okay, I found it. use the metasploit port to receive
.187: okay, it's sent
.187: 7181f4d45de00ae35b6cf8201c8d852b
.203: hash is good
```

Angela Bennett is Sandra Bullock's character in *The Net* (1995). Her login in the film is **`BER5348833`**. The chat also gave me the tool (cryptcat, which is netcat with Twofish encryption) and an MD5 to check the result against.

### Step 3 — Decrypting the cryptcat stream

I dumped the client-to-server payload of the 4444 stream, in order:

```bash
tshark -r pcap_chal.pcap -Y "tcp.srcport==56446 && tcp.len>0" -T fields -e tcp.payload
```

Then I replayed it into a cryptcat listener using the key. On Kali, `apt install cryptcat` provides it:

```bash
cryptcat -l -p 4444 -k BER5348833 > dec.out &
nc -q 2 127.0.0.1 4444 < enc.bin
md5sum dec.out
# 7181f4d45de00ae35b6cf8201c8d852b  dec.out   <-- matches the hash from the chat
```

`dec.out` was a **64-bit stripped Linux executable** (HINT3: *"built to run in an amd64 Kali Linux environment"*).

### Step 4 — Getting the flag out of the binary

`strings` showed it was a small IRC client: `irc.cct`, `PRIVMSG #flag :CCT{`, and a scrambled string built on the stack:

```
gf1j7_n_r6_bg_g0t_f4u_re3ug_qe@m1j_c@pc_n_f'f3u
```

ROT13 followed by reversing the string mostly made sense, but I wasn't sure of the exact transform at the edges. Running the binary was quicker than reversing it. I pointed `irc.cct` at localhost in `/etc/hosts`, started a tiny fake IRC server on 6667 that sends `001` and `376` (end of MOTD), and ran the bot:

```
RECV b'CAP LS 302\r\nUSER cct2019 cct2019 irc.cct :realname\r\nNICK cct\r\n'
RECV b'JOIN #flag\r\n'
RECV b"PRIVMSG #flag :CCT{h3's_a_pc@p_w1z@rd_th3re_h4s_g0t_to_6e_a_7w1st}\r\n"
```

**Flag:** `CCT{h3's_a_pc@p_w1z@rd_th3re_h4s_g0t_to_6e_a_7w1st}`

---

## Task 2 — re3

`file` reported **PE32, Mono/.NET assembly, GUI**, only 11 KB in size. A .NET binary decompiles almost back to source, so I didn't need a Windows VM. I used `monodis` from `mono-utils`. It segfaulted until I also installed `libmono-system-windows-forms4.0-cil`, because it needs the WinForms metadata to resolve types.

The form has four `HScrollBar` sliders (maximum 1032) and a **Check!** button. The button handler (`eventHandlerA`) reads the four values `a, b, c, d` and calls `goodBoy` only if all of these hold:

```
a + b + c + d == 711
a * b * c * d == 711000000
a > b > c > d
```

That's the classic "7-11" puzzle: four prices that add up to $7.11 and also multiply to $7.11. Scaled to cents, I brute-forced it, and there is exactly one solution:

```
(316, 150, 125, 120)
```

`goodBoy` XORs each byte of the 32-byte static array `byteA` with `(c_field ^ arg2)`. Here `c_field` = 177 (set in the constructor) and `arg2` is the **second** slider's value, 150. (For an instance method, `ldarg.0` is `this`, so `ldarg.2` is the second slider.)

```python
A = bytes.fromhex('1416641715636461636215616461101510171611621566101712136511636612')
print(bytes(x ^ (177 ^ 150) for x in A).decode())
# 31C02DCFDE2FCF727016E2A7054B6DA5
```

For completeness: `badBoy` XORs `byteB` with `0x33` and gives "None shall pass! Again? Give up?".

**Key:** `31C02DCFDE2FCF727016E2A7054B6DA5`

---

## Task 3 — for1

The file is a JPEG of a 4-rotor Enigma machine. I noticed faint text across the top of the image: **`0ni0n_0f_0bfu5c@ti0n`**. I noted it and kept going.

### Step 1 — Metadata and appended data

`exiftool` showed Artist/Author **Ed** and a Morse code Description:

```
.--- ..- ... - .- .-- .- .-. -- ..- .--. .-. .. --. .... - ..--..
→ JUSTAWARMUPRIGHT?
```

`binwalk` found an encrypted **zip appended at offset 29202** containing `fakeflag.txt`. I carved it out with `dd` and tried the Morse text. Following HINT1 (*"try all lower-case"*), `justawarmupright?` opened it:

> I didn't say it would be easy, Neo. Peer into the Matrix. See what others cannot and witness the truth ...
> PW: Z10N0101

Despite the file name, it wasn't a dead end. It handed me another password.

### Step 2 — steghide

"See what others cannot" suggested data embedded in the image itself, and the JPEG had steghide capacity. `steghide extract -p Z10N0101` worked (case-sensitive here, as written in the note) and gave me **another zip** containing `cipher.txt`, `config.txt` and `flag.zip`.

That zip was encrypted too. This is where the faint text from the top of the image came in. `0ni0n_0f_0bfu5c@ti0n` ("onion of obfuscation") opened it. This was the "concurrent steps" situation HINT2 describes: I had the password before I found the file it belonged to.

### Step 3 — Enigma M4

```
cipher.txt:  FSXL PXTH EKYT DJXS PYMO JLAY VPRP VO
config.txt:  C G. VI. VII. VIII. AMTU RING AM BY CH DR EL FX GO IV JN KU PS QT WZ
```

The task's update note says to replace that ciphertext with `JHSL PGLW YSQO DQVL PFAO TPCY KPUD TF`, because of an old cryptii bug, so I used the corrected one.

I read the config as an **Enigma M4** key sheet:

- Reflector **C** (thin, UKW-C)
- Rotors **Gamma (G), VI, VII, VIII**
- **AMTU** and **RING** are the start positions and the ring settings, but the sheet doesn't say which is which
- Plugboard: 13 pairs `AM BY CH DR EL FX GO IV JN KU PS QT WZ`

I used `py-enigma`, which only allows 10 plugboard pairs, so I raised its `MAX_PAIRS` to 13. Then I tried both ways of assigning AMTU and RING. Rings `RING` with start position `AMTU` decrypted cleanly:

```
CTFFORENSICSISNOTREALFORENSICS
```

### Step 4 — flag.zip

Following HINT1 again, the lower-case version `ctfforensicsisnotrealforensics` opened `flag.zip`:

**Flag:** `CCT{Well_that_wasn't_such_a_chore_now_was_it?}`

---

## Takeaways

- **pcap1:** Rebuild the first file with tshark's `usb.capdata`, not scapy, and check the MTP container length against the bytes you recovered. Odd-length ICMP payloads are a classic covert channel. When the chat hands you an MD5, use it to confirm the decryption before going further.
- **re3:** .NET binaries decompile almost to source, so there's no need to fight the GUI. Read the button handler's checks, solve the math, then run the XOR yourself.
- **for1:** Pay attention to anything odd in the image itself, like faint text. A file called `fakeflag.txt` can still hold a real password. Steghide and Enigma configs are both common CCT-style layers.
- **crypto1:** Punctuation inside words points to a keyboard-layout swap. When a hint describes a password vaguely, brute-forcing a pattern beats guessing. A string of digits limited to 1–6 is a good sign of run-length-encoded bits.
