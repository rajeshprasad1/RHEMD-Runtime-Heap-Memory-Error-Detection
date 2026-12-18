<div align="center">

# RHEMD

**Runtime Heap Memory Error Detection for C programs, with no recompilation of your source code.**

![Platform](https://img.shields.io/badge/platform-Linux%20x86--64-blue)
![Language](https://img.shields.io/badge/language-C%20%7C%20JavaScript-555)
![Built with Frida](https://img.shields.io/badge/built%20with-Frida-ef6456)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

[Features](#features) ·
[Quick start](#quick-start) ·
[Example](#example) ·
[How it works](#how-it-works) ·
[Project layout](#project-layout) ·
[Limitations](#limitations) ·
[Contributing](#contributing)

</div>

---

RHEMD finds heap memory bugs in a **compiled, unmodified** C program. It
starts the program under [Frida](https://frida.re), sends the program's calls
to `malloc`, `free`, `memcpy`, `strcpy` and 27 other libc functions through a
small checking library, and writes every error it finds, **with source line
numbers**, to `memgrind.log`.

RHEMD builds on *YAHMD – Yet Another Heap Memory Debugger* (Debapriyay
Mukhopadhyay and Subhas C. Nandy). YAHMD's checker, **memgrind**, needs
checking macros added to the program's source by hand. RHEMD connects
memgrind to the program while it runs, so the source stays as it is.

## Features

- **Buffer overruns**: reads and writes past the end of a heap block,
  including through interior pointers (`buf + i`, struct fields).
- **Use after free**: any access through a pointer to a freed block.
- **Double frees and invalid frees**: freeing twice, freeing a pointer into
  the middle of a block, freeing stack or global memory.
- **Memory leaks**: blocks still allocated at exit, sorted by allocation
  line.
- **Executable heap**: heap memory made executable with `mprotect`
  (shellcode-style); the first 256 bytes are dumped to
  `memgrind-payload.log`.
- **Memory limit**: reports a program that holds more than 900 MiB.
- **The program keeps running**: small overflows land in a hidden 64-byte
  redzone, larger writes are cut short, and bad frees are swallowed, so the
  program survives long enough to write its report.
- **Thread-safe**: one lock serialises bookkeeping; libc's copies run
  outside it.
- **Low overhead**: only the hooked calls are checked (tens of nanoseconds
  each); the rest of the program runs at full speed.

## Quick start

### Requirements

| Requirement | Why |
|---|---|
| Linux x86-64 | ELF/GOT redirection and `/proc` |
| `gcc`, `make` | build the detector library and test programs |
| [Frida](https://frida.re) (`pip install frida-tools`) | start the program and load the detector into it |
| `objdump` (binutils) | read the program's line table once at startup |

### Build

```bash
git clone https://github.com/rajeshprasad1/RHEMD-Runtime-Heap-Memory-Error-Detection.git rhemd
cd rhemd
make            # builds librhemd.so and every program in targets/
```

### Run

```bash
frida -f targets/<program> -l scripts/hook.js -q -t 60
# or
make run TARGET=targets/<program>

cat memgrind.log
```

Root is not needed. `memgrind.log` is written to the folder you run from and
replaced by the next run. Frida may detach as soon as the hooks are in place;
the checks keep running inside the program.

### Checking your own program

Build it the same way as the test programs:

```bash
gcc -O0 -g -fno-builtin -o myprog myprog.c
frida -f ./myprog -l scripts/hook.js -q -t 60
```

| Flag | Why |
|---|---|
| `-g` | debug info, for line numbers |
| `-O0` | keeps line numbers accurate |
| `-fno-builtin` | keeps `memcpy`, `strlen`, ... real calls that can be hooked |

## Example

[`targets/case1_frida.c`](targets/case1_frida.c) reads past small blocks,
uses freed memory and leaks three blocks. Its report:

```text
************* MEMGRIND APPLICATION TESTING ***************
Memory Overrun Detected           - Line No 14: read of 64 bytes from a 16-byte block allocated at line 9
Memory Overrun Detected           - Line No 14: read of 64 bytes from a 16-byte block allocated at line 10
...
Illegal Access of Memory Detected - Line No 22: read of 4 bytes from a freed 32-byte block allocated at line 21
Illegal Access of Memory Detected - Line No 24: read of 1 byte from a freed 32-byte block allocated at line 23
Illegal Access of Memory Detected - Line No 26: read of 4 bytes from a freed 32-byte block allocated at line 25
LEAK: 16 bytes allocated at line 9
LEAK: 16 bytes allocated at line 10
LEAK: 16 bytes allocated at line 31

++++++++++++++++++ MEMGRIND STATS ++++++++++++++++++
Bookkeeping in use               - 672 Bytes
Memory Consumed by Program       - 64 Bytes
Total Heap variables Allocated   - 6
No. of Heap variables still Live - 3
************* Exit from  MEMGRIND UNIT Testing with code 0 ***************
```

### Report reference

| Report line | Meaning |
|---|---|
| `Memory Overrun Detected - Line No N: write of 64 bytes into a 16-byte block allocated at line M` | An access through a hooked function goes past the end of a block. |
| `Illegal Access of Memory Detected - Line No N: read of 4 bytes from a freed 32-byte block ...` | Use after free. |
| `Double Free Detected - Line No N: this block was already freed` | `free` or `realloc` of a freed block. |
| `Invalid Free Detected - Line No N: 0x... is 8 bytes into a 32-byte block` | `free` of a pointer `malloc` did not return. |
| `Memory Limit Exceeded - Line No N` | The program holds more than 900 MiB. |
| `LEAK: 16 bytes allocated at line 22` | A block still allocated at exit. |
| `[*] PAYLOAD EXTRACTION (MPROTECT) ...` (in `memgrind-payload.log`) | A heap block was made executable. |

### Output files

| File | When it is written |
|---|---|
| `memgrind.log` | Every run: errors as they happen, then leaks and statistics at exit. |
| `memgrind-payload.log` | Only when heap memory is made executable. |
| `memgrind-debug.log` | Only when memgrind's log level is raised in the source. |
| `memgrind-snap.log` | Only when the `MEMGRIND_DUMP_MEMORY_STATUS` macro is used. |

## How it works

```text
 frida -f program -l scripts/hook.js
   │  1. Frida starts the program paused and runs hook.js inside it
   ▼
 hook.js
   │  2. loads librhemd.so into the program
   │  3. calls rhemd_init(): memgrind starts, the line table is read once
   │     (objdump), the exit report is registered with on_exit()
   │  4. rewrites the program's GOT: its calls to malloc, free, memcpy,
   │     strcpy, strlen, ... (31 functions) now go to rhemd_malloc, ...
   ▼
 the program runs (Frida may detach now)
   │  every hooked call, e.g. memcpy(dest, src, 64):
   ▼
 rhemd_memcpy  (src/shim.c)
   │  5. lock; find the blocks src and dest belong to
   │  6. past the block's end? block already freed? → report with line number
   │  7. unlock; do the real memcpy, cut short at the end of the redzone
   ▼
 exit() or return from main
   │  8. exit report: leaks, then statistics
   ▼
 memgrind.log
```

The main ideas:

- **GOT redirection.** A program calls libc through a table of addresses,
  the Global Offset Table (GOT). `hook.js` rewrites the program's own entries,
  so only the program's calls reach RHEMD; libc's internal calls do not. This
  is more reliable than Frida's inline `Interceptor` hooks, which corrupted
  glibc's `mempcpy`, lost the caller's address and deadlocked threads.
- **Line numbers** come from each call's return address, looked up in the
  DWARF line table that `objdump --dwarf=decodedline` reads once at startup.
- **Records.** Every block gets a record (start, size, allocation line,
  freed or not) in a hash table keyed by start address, plus an
  address-sorted array that finds the block an interior pointer belongs to.
- **Redzone.** Each block has 64 hidden bytes after it, so a small overflow
  never reaches glibc's own data.
- **Quarantine.** Freed blocks are never given back to glibc, so their
  addresses are never reused. A later access through a stale pointer is
  therefore a certain use after free, and a second `free` a certain double
  free.
- **realloc** is done as malloc + copy + free, so the old block is
  quarantined too.

## Project layout

```text
.
├── scripts/
│   └── hook.js          # Frida script: loads librhemd.so, calls rhemd_init, rewrites the GOT
├── src/
│   ├── shim.c           # the rhemd_* hooks: locking, checks, write limits, line table, payload dumps
│   ├── memgrind.c       # block records, counters and the report (memgrind.log)
│   └── memgrind.h       # memgrind's API, error kinds and MEMGRIND_* macros
├── targets/             # small, deliberately buggy C programs to try RHEMD on
└── Makefile
```

The programs in `targets/` imitate common attack patterns, such as heap
overflows, use after free and shellcode droppers, to give RHEMD something to
find. They are harmless: their "shellcode" is a few NOP instructions and a
return, and none of them touch the network or change files. The one that
calls `system()`, `vuln_uaf.c`, runs `echo` under RHEMD; without RHEMD its
use-after-free bug makes it start an ordinary shell instead.

| Layer | Knows about | Does not know about |
|---|---|---|
| `hook.js` | Frida, where the library is, the GOT | memory checking |
| `shim.c` | libc semantics, redzones, threads, line numbers, payloads | how blocks are stored |
| `memgrind.c` | blocks and their state, the report format | libc, threads, Frida |

memgrind's original `MEMGRIND_*` macros still work unchanged, for programs
that prefer source instrumentation (see `src/memgrind.h`).

### Make targets

| Command | What it does |
|---|---|
| `make` | Build `librhemd.so` and all targets. |
| `make run TARGET=targets/<program>` | Run one program under RHEMD. |
| `make clean` / `make clean-logs` | Remove build outputs / log files. |
| `make help` | List the targets. |

## Limitations

RHEMD checks memory only through the functions it hooks. In particular:

- **Plain loads and stores are not seen.** A loop such as
  `for (...) buf[i] = 0;` past the end is missed (`targets/vuln_loop.c`), as
  is an overflow from one struct field into the next inside one block
  (`targets/vuln_funcptr.c`).
- **Heap only.** Stack, globals and `mmap`'d memory are not checked.
- **Only the program's own calls.** Calls made by other shared libraries,
  and statically linked programs, are not covered.
- **No underruns.** The redzone is only after each block.
- **Not every libc function is hooked**: `sprintf`, `snprintf`, `fgets`,
  `read`, `recv` and others are not yet.
- **The exit report needs a normal exit.** A crash, `abort()`, `_exit()` or
  `SIGKILL` loses the leak list (error lines already written stay on disk).
- **Memory grows with total allocation**, because the quarantine never frees.
  Growing a buffer one byte at a time with `realloc` is the worst case:
  20,000 growths use about 220 MB. Suited to test programs, not to
  long-running servers.
- Without `-g` or without `objdump`, every line number is 0.

## Contributing

Issues and pull requests are welcome. Before opening a pull request:

1. Build with `make` and run the programs in `targets/` under RHEMD to
   check that the reports are what you expect.
2. If a change is meant to alter what RHEMD reports, explain why in the pull
   request.
3. To hook a new libc function, follow the pattern of an existing
   `rhemd_*` hook in `src/shim.c` and add its name to the list in
   `scripts/hook.js`.

## Acknowledgements

- *YAHMD – Yet Another Heap Memory Debugger*, by Debapriyay Mukhopadhyay and
  Subhas C. Nandy, the basis of memgrind.
- [Frida](https://frida.re), the dynamic instrumentation toolkit RHEMD runs on.

## License

No license has been chosen yet. Until one is added, all rights are reserved
by the authors.
