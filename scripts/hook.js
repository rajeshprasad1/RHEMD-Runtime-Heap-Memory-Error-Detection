/***************************************************************************
 * RHEMD - Runtime Heap Memory Error Detection
 *
 * hook.js - the Frida script that attaches RHEMD to a target. It loads
 * librhemd.so into the target, calls rhemd_init() and points the target's
 * GOT entries for the hooked libc functions at the rhemd_* replacements.
 *
 * Usage: frida -f <target> -l scripts/hook.js [-q] [-t <secs>]
 *
 * The report is written to ./memgrind.log when the target exits.
 ***************************************************************************/

/*
 * Module.load() kills the target if it is given a library the target has
 * already loaded under a path with ".." in it, so paths are cleaned first.
 */
function cleanPath(path) {
    var parts = [];
    path.split('/').forEach(function (part) {
        if (part === '..') parts.pop();
        else if (part !== '' && part !== '.') parts.push(part);
    });
    return '/' + parts.join('/');
}

/*
 * Prefers the copy the target linked itself (case1_direct). Otherwise looks
 * next to the target, one and two folders up, then in the current folder.
 */
function loadLibrary() {
    var loaded = Process.findModuleByName('librhemd.so');
    if (loaded !== null) {
        console.error('[hook.js] using ' + loaded.path + ' (loaded by the target)');
        return loaded;
    }
    var targetDir = Process.mainModule.path.replace(/[^/]*$/, '');
    var candidates = [
        targetDir + 'librhemd.so',
        targetDir + '../librhemd.so',
        targetDir + '../../librhemd.so',
        Process.getCurrentDir() + '/librhemd.so'
    ];
    for (var i = 0; i < candidates.length; i++) {
        try {
            var module = Module.load(cleanPath(candidates[i]));
            console.error('[hook.js] using ' + module.path);
            return module;
        } catch (e) {
        }
    }
    throw new Error('librhemd.so not found (looked at ' + candidates.join(', ') + '); run make first');
}

var lib = loadLibrary();

/*
 * Must run before the GOT is patched: it reads the line table through
 * objdump and registers the exit report with on_exit().
 */
var initTracker = new NativeFunction(lib.findExportByName('rhemd_init'), 'void', []);
initTracker();

var warned = {};
function warn(where, e) {
    if (warned[where]) return;
    warned[where] = true;
    console.error('[hook.js] ' + where + ': ' + e);
}

/*
 * GOT patching is used instead of Interceptor: Interceptor on memcpy breaks
 * glibc's mempcpy, loses the return address (so no line numbers) and
 * deadlocks with the shim's lock. Only the main module's imports are
 * patched, so libc's internal calls are left alone.
 */
var HOOKED_FUNCTIONS = [
    'malloc', 'calloc', 'valloc', 'realloc', 'posix_memalign', 'free',
    'mprotect',
    'memcpy', '__memcpy_chk',
    'memmove', '__memmove_chk',
    'memset', '__memset_chk',
    'strcpy', '__strcpy_chk',
    'strncpy', '__strncpy_chk',
    'strcat', '__strcat_chk',
    'memcmp', 'bcmp',
    'strcmp', 'strncmp',
    'memchr', 'strlen',
    'strdup', 'strndup', 'getline', 'getdelim', 'asprintf', 'vasprintf'
];

var mainImports = Process.mainModule.enumerateImports();

function redirectImport(name, replacement) {
    if (replacement === null) {
        /* never write NULL into the GOT */
        warn('redirect ' + name, 'rhemd_' + name + ' is missing from librhemd.so (rebuild it)');
        return;
    }
    mainImports.forEach(function (imp) {
        if (imp.name !== name || !imp.slot) return;
        /* RELRO: make just this page writable, then restore it */
        var page = imp.slot.and(ptr(Process.pageSize - 1).not());
        var prot = Process.findRangeByAddress(imp.slot).protection;
        Memory.protect(page, Process.pageSize, 'rw-');
        imp.slot.writePointer(replacement);
        Memory.protect(page, Process.pageSize, prot);
    });
}

HOOKED_FUNCTIONS.forEach(function (name) {
    redirectImport(name, lib.findExportByName('rhemd_' + name));
});

/*
 * Nothing is restored on unload: librhemd.so stays loaded in the target, so
 * the patched GOT entries stay valid after Frida detaches.
 */
