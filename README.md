# RHEMD – Runtime Heap Memory Error Detection

RHEMD finds heap memory errors in a compiled C program without changing its
source code. It runs the program under [Frida](https://frida.re), checks the
program's calls to `malloc`, `free`, `memcpy`, `strcpy` and other libc
functions, and writes what it finds, with source line numbers, to
`memgrind.log`.

It reports:

- buffer overruns (reads and writes past the end of a block)
- use of freed memory
- double frees and invalid frees
- memory leaks
- heap memory being made executable

## Quick start

Requirements: Linux x86-64, gcc, make, Frida (`pip install frida-tools`) and
`objdump` (binutils).

```
make
frida -f targets/<program> -l scripts/hook.js -q -t 60
cat memgrind.log
```

Build your own program with `gcc -O0 -g -fno-builtin` so that line numbers
are accurate and libc calls can be hooked.

## Limits

- Only memory accessed through hooked libc functions is checked; a plain
  loop that writes past the end of an array is not seen.
- Only heap memory is checked, not the stack or globals.
- The report is written when the program exits normally; a crash loses it.
