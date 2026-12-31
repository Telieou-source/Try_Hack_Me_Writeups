# TryHackMe: Abusing Windows Internals — Walkthrough

**Room:** https://tryhackme.com/room/abusingwindowsinternals
**Type:** Red Teaming → Host Evasions (MAX)
**Target:** 10.144.146.5 (Windows 10 / `INJECTION-SANDBOX`, worked over RDP/split-view as `THM-Attacker`)

---

## Overview

This room is a guided tour through the classic process-injection family, each technique driven by a pre-built C++ injector sitting in `C:\Users\THM-Attacker\Desktop\Injectors`. There's nothing to exploit remotely — the "solve" for each task is picking a valid target process owned by `THM-Attacker`, feeding its PID (or name) to the right injector, and reading the flag out of the MessageBox that the injected shellcode pops.

The injectors available on the desktop:

| File | Technique |
|---|---|
| `shellcode-injector.exe` | Classic shellcode injection |
| `hollowing-injector.exe` | Process hollowing |
| `thread-injector.exe` | Thread execution hijacking |
| `dll-injector.exe` (+ `evil.dll`) | DLL injection |
| `simplehollow.exe`, `evil.exe` | supporting/alt binaries |

Tasks 1, 6, 7, 8 are reading/concept tasks; Tasks 2–5 are the hands-on injections.

---

## Task 2 — Abusing Processes (Shellcode Injection)

The shellcode injector follows the textbook four steps: `OpenProcess(PROCESS_ALL_ACCESS)` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread`. It takes a single argument: the PID of the process to inject into.

First I needed a target owned by `THM-Attacker`:

```cmd
tasklist /FI "USERNAME eq THM-Attacker"
```

That listed the usual session processes plus `badr.exe` (PID **1464**) — the room's custom "Injection Sandbox v1.2 -badr" process, which is clearly the intended victim. I moved into the injector directory and fired it:

```cmd
cd %USERPROFILE%\Desktop\Injectors
shellcode-injector.exe 1464
```

A MessageBox popped from `badr.exe` with the flag.

> **Flag:** `THM{1nj3c710n_15_fun!}`

---

## Task 3 — Expanding Process Abuse (Process Hollowing)

Hollowing is the six-step dance: create a suspended process, open a malicious image, un-map the legit code with `ZwUnmapViewOfSection`, re-allocate and write the malicious PE section-by-section, repoint the entry point via `SetThreadContext`, then `ResumeThread`.

This injector wants **two** args — a PID and an executable name:

```cmd
hollowing-injector.exe 1464 badr.exe
```

`badr.exe` was still PID 1464, so I reused it. The console printed the full hollowing play-by-play (un-mapping the victim base, writing `.text/.rdata/.data/.rsrc/.reloc`, setting the entry point in EAX, resuming the thread) and then a flag box appeared. Note this flag came from the injector's own output path, not the generic shellcode popup — because hollowing swaps in a different replacement image.

> **Flag:** `THM{7h3r35_n07h1n6_h3r3}`

---

## Task 4 — Abusing Process Components (Thread Execution Hijacking)

This is the eleven-step technique: open the process, alloc+write shellcode, snapshot threads with `CreateToolhelp32Snapshot`, `OpenThread` → `SuspendThread` → `GetThreadContext`, repoint RIP to the shellcode, `SetThreadContext`, `ResumeThread`. One arg: the PID.

**This is where I hit a dead end.** My instinct was to reuse `badr.exe` (1464) again:

```cmd
thread-injector.exe 1464
```

It returned cleanly — no console output, no popup, nothing. I ran it a couple more times with the same result. The problem: thread hijacking needs a target thread it can cleanly suspend and repoint, and `badr.exe`'s threads weren't cooperating (its main thread was tied up, not sitting idle in a message loop). Shellcode injection and hollowing had worked on badr because they spawn their *own* execution; hijacking has to borrow an *existing* thread.

The course-correction: spawn a fresh process with a known-idle UI thread. Notepad is the textbook choice — its main thread parks in a `GetMessage` loop, perfect for hijacking.

```cmd
start notepad
tasklist /FI "IMAGENAME eq notepad.exe"
```

(Minor friction: Notepad steals keyboard focus when it launches, so after `start notepad` I had to click back into the cmd window before the next command — otherwise it types into Notepad.)

Notepad came up as PID **5796**. Hijacking it worked instantly:

```cmd
thread-injector.exe 5796
```

The flag box popped **owned by Notepad** (the hijacked thread executed the shellcode in Notepad's context). Worth noting the hijack corrupts that thread, so this Notepad instance died afterward — relevant for the next task.

> **Flag:** `THM{w34p0n1z3d_53w1n6}`

---

## Task 5 — Abusing DLLs (DLL Injection)

DLL injection here enumerates the target **by name** (`CreateToolhelp32Snapshot` + `Process32First/Next`), opens it, writes the DLL *path* into its memory, then `CreateRemoteThread` pointed at `LoadLibraryA`. Args: process name + the malicious DLL.

First attempt failed silently — because the Notepad from Task 4 had already died, so there was no `notepad.exe` to find:

```cmd
dll-injector.exe notepad.exe evil.dll     :: returned cleanly, but no notepad existed
```

So I spawned a fresh one:

```cmd
start notepad
```

I then tried supplying the full absolute path to `evil.dll` to be safe about `LoadLibrary` resolution — but the long backslash-heavy path got mangled by the terminal (characters dropped, producing a bogus `dll-ierectesktop\...` path and "system cannot find the path specified"). Since I was already sitting in the `Injectors` directory, the relative name was the cleaner call:

```cmd
dll-injector.exe notepad.exe evil.dll
```

A flag box appeared owned by Notepad — `evil.dll`'s `DllMain` firing on load.

> **Flag:** `THM{n07_4_m4l1c10u5_dll}`

---

## Task 6 — Memory Execution Alternatives (concept)

No machine interaction — three questions straight from the task text covering void function pointers, APCs, and section manipulation.

- **What protocol is used to execute asynchronously in the context of a thread?** → `Asynchronous Procedure Call`
- **What is the Windows API call used to queue an APC function?** → `QueueUserAPC`
- **Can the void function pointer be used on a remote process? (y/n)** → `n` (it only works on *locally* allocated memory)

---

## Task 7 — Case Study in Browser Injection and Hooking (concept)

A reverse-engineering case study of TrickBot's browser-hooking engine (credit: SentinelLabs).

- **What alternative Windows API call was used by TrickBot to create a new user thread?** → `RtlCreateUserThread`
- **Was the injection technique employed by TrickBot reflective? (y/n)** → `y`
- **What function name was used to manually write hooks?** → `write_hook_iter`

---

## Summary of flags

| Task | Technique | Flag |
|---|---|---|
| 2 | Shellcode injection | `THM{1nj3c710n_15_fun!}` |
| 3 | Process hollowing | `THM{7h3r35_n07h1n6_h3r3}` |
| 4 | Thread execution hijacking | `THM{w34p0n1z3d_53w1n6}` |
| 5 | DLL injection | `THM{n07_4_m4l1c10u5_dll}` |

## Takeaways

- **Match the technique to the target.** Shellcode injection and hollowing create their own execution and worked fine against the sandbox process `badr.exe`. Thread hijacking must borrow an *existing, idle* thread — so it needed a fresh Notepad (idle message loop), not badr.
- **Hijacking is destructive** to the thread it steals; expect the victim process to die afterward, which is why Task 5 needed its own fresh Notepad.
- **DLL injection targets by name**, so the target just has to be running when you call the injector.
- **Watch the terminal with long paths** — backslash-heavy absolute paths got garbled over the automated session; running from inside the `Injectors` directory and using relative names was more reliable.
