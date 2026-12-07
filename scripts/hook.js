// usage: frida -f <target> -l scripts/hook.js [-q] [-t <secs>]
// report is written to ./memgrind.log on target exit

// Module.load kills the target if the path has ".." and the lib is already loaded
function cleanPath(path) {
    var parts = [];
    path.split('/').forEach(function (part) {
        if (part === '..') parts.pop();
        else if (part !== '' && part !== '.') parts.push(part);
    });
    return '/' + parts.join('/');
}

// prefer the copy the target linked itself (case1_direct), else search near the target / cwd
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

// must run before the GOT patching: reads the line table via objdump and registers on_exit
var initTracker = new NativeFunction(lib.findExportByName('rhemd_init'), 'void', []);
initTracker();

var warned = {};
function warn(where, e) {
    if (warned[where]) return;
    warned[where] = true;
    console.error('[hook.js] ' + where + ': ' + e);
}

// GOT patching instead of Interceptor: Interceptor on memcpy breaks glibc's mempcpy,
// loses returnAddress (no line numbers) and deadlocks with the shim's lock.
// only the main module's imports are patched, libc-internal calls are untouched.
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
        // don't write NULL into the GOT
        warn('redirect ' + name, 'rhemd_' + name + ' is missing from librhemd.so (rebuild it)');
        return;
    }
    mainImports.forEach(function (imp) {
        if (imp.name !== name || !imp.slot) return;
        // RELRO: unprotect just this page, then restore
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

// no cleanup on unload: librhemd.so stays loaded, so the GOT entries stay valid
