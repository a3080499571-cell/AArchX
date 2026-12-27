/* C++ exceptions (Itanium ABI) and the minimal Objective-C exception path.
 * exc1: throw E{7} through 3 frames, catch (const E&) reads e.code = 7.
 * exc2: a destructor runs in a cleanup landing pad during unwinding (exit 5).
 * exc3: catch type mismatch (A then B), rethrow, catch (...) = exit 30.
 * exc_objc: objc_exception_throw(0x1234) caught by @catch (id) = exit 0x34. */
#include <stdio.h>
#include <stdint.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

static int run_one(const char *so, const char *img)
{
    setenv("OCERZ_JIT_CODE_KB", "65536", 1);
    void *h = dlopen(so, RTLD_NOW | RTLD_LOCAL);
    if (!h) { printf("dlopen FAIL: %s\n", dlerror()); return -1; }
    int (*run)(const char*, int, char**, char**) = dlsym(h, "ocerz_android_run");
    char *av[] = { (char*)img, NULL }; char *ev[] = { NULL };
    int rc = run(img, 1, av, ev);
    dlclose(h);
    return rc;
}

int main(int argc, char **argv) {
    const char *so = argc > 1 ? argv[1] : "/tmp/libocerz_exc.so";
    const char *dir = argc > 2 ? argv[2] : "/tmp/exc";
    struct { const char *name; int want; } t[] = {
        { "exc", 7 }, { "exc2", 5 }, { "exc3", 30 }, { "exc_objc", 0x34 },
    };
    int fail = 0;
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        char p[1024];
        snprintf(p, sizeof p, "%s/x86_%s", dir, t[i].name);
        int rc = run_one(so, p);
        printf("[%s] exit %d want %d\n", t[i].name, rc, t[i].want);
        if (rc != t[i].want) fail = 1;
    }
    if (!fail) printf("EXC OK\n");
    return fail;
}
