/* Launch a program under the Win32 debug API and report where it faults, by module-relative address.
 *
 *   crashcatch <exe> [working dir]      launch it under the debugger
 *   crashcatch --pid <pid>              attach to one already running (preferred for an interactive game)
 *
 * For a game that writes no log and leaves no crash dump. An unhandled exception prints the exception code,
 * the faulting address, the owning module and the address MINUS that module's base - the RVA, which is what
 * maps straight onto a Ghidra address and therefore onto a function name.
 *
 * Why its own program rather than Python: on win-arm64 a native ARM64 process cannot read an emulated x64
 * thread's context, and the debug API needs the debuggee's own architecture. Build it as x64 with MSVC's
 * cross compiler and it debugs an x64 game under the OS's x64 emulation:
 *
 *   "<VS>\VC\Auxiliary\Build\vcvarsall.bat" arm64_x64 && cl /nologo /O2 /MT crashcatch.c /Fe:crashcatch.exe
 *
 * First-chance exceptions are reported and continued, because a program may handle its own; only an
 * exception the program does not handle (reported a second time) is fatal and ends the run.
 *
 * Prefer --pid for anything interactive. Launching a game this way made Poker Night hang at start-up with two
 * threads and no window: debugger and debuggee were both running under x64 emulation and the start-up path
 * never got through. Attaching once it is already at its menu avoids that path entirely, and
 * DebugSetProcessKillOnExit(FALSE) means killing the debugger leaves the game alive.
 */
#include <windows.h>
#include <stdio.h>

static void describe(DWORD code)
{
    const char *s = "unknown";
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:      s = "ACCESS_VIOLATION"; break;
        case EXCEPTION_ILLEGAL_INSTRUCTION:   s = "ILLEGAL_INSTRUCTION"; break;
        case EXCEPTION_INT_DIVIDE_BY_ZERO:    s = "INT_DIVIDE_BY_ZERO"; break;
        case EXCEPTION_STACK_OVERFLOW:        s = "STACK_OVERFLOW"; break;
        case EXCEPTION_PRIV_INSTRUCTION:      s = "PRIV_INSTRUCTION"; break;
        case EXCEPTION_IN_PAGE_ERROR:         s = "IN_PAGE_ERROR"; break;
        case EXCEPTION_BREAKPOINT:            s = "BREAKPOINT"; break;
        case 0xC0000374:                      s = "HEAP_CORRUPTION"; break;
        case 0xE06D7363:                      s = "C++ exception (throw)"; break;
        default: break;
    }
    printf("  code      0x%08lx  %s\n", code, s);
}

/* The module containing `addr`, and its base, via the loaded-module list of the debuggee. */
static void locate(HANDLE proc, void *addr, char *name, size_t nname, void **base)
{
    MEMORY_BASIC_INFORMATION mbi;
    *base = NULL;
    name[0] = 0;
    if (!VirtualQueryEx(proc, addr, &mbi, sizeof mbi))
        return;
    *base = mbi.AllocationBase;
    if (*base)
        GetModuleFileNameExA(proc, (HMODULE)*base, name, (DWORD)nname);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: crashcatch <exe> [working dir]\n");
        return 2;
    }
    PROCESS_INFORMATION pi = { 0 };
    if (strcmp(argv[1], "--pid") == 0) {
        /* Attach, which is what anything interactive wants: launching Poker Night under the debugger hung it
         * at start-up with two threads and no window, debugger and debuggee both being emulated x64.
         * KillOnExit(FALSE) means killing this program leaves the game running. */
        if (argc < 3) {
            fprintf(stderr, "usage: crashcatch --pid <pid>\n");
            return 2;
        }
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 0);
        if (!DebugActiveProcess(pid)) {
            fprintf(stderr, "DebugActiveProcess(%lu) failed: %lu\n", pid, GetLastError());
            return 1;
        }
        DebugSetProcessKillOnExit(FALSE);
        pi.dwProcessId = pid;
        pi.hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        printf("attached to pid %lu\n", pid);
    }
    else {
        STARTUPINFOA si = { sizeof si };
        if (!CreateProcessA(argv[1], NULL, NULL, NULL, FALSE,
                            DEBUG_ONLY_THIS_PROCESS, NULL, argc > 2 ? argv[2] : NULL, &si, &pi)) {
            fprintf(stderr, "CreateProcess failed: %lu\n", GetLastError());
            return 1;
        }
        printf("debugging pid %lu: %s\n", pi.dwProcessId, argv[1]);
    }
    fflush(stdout);

    DEBUG_EVENT ev;
    int first_seen = 0;
    for (;;) {
        if (!WaitForDebugEvent(&ev, INFINITE))
            break;
        DWORD cont = DBG_EXCEPTION_NOT_HANDLED;

        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            EXCEPTION_RECORD *r = &ev.u.Exception.ExceptionRecord;
            DWORD code = r->ExceptionCode;
            /* the loader breakpoint at start-up is normal; swallow it */
            if (code == EXCEPTION_BREAKPOINT && !first_seen) {
                first_seen = 1;
                cont = DBG_CONTINUE;
            }
            else {
                char mod[MAX_PATH];
                void *base = NULL;
                locate(pi.hProcess, r->ExceptionAddress, mod, sizeof mod, &base);
                printf("%s exception in thread %lu\n",
                       ev.u.Exception.dwFirstChance ? "first-chance" : "UNHANDLED", ev.dwThreadId);
                describe(code);
                printf("  address   %p\n", r->ExceptionAddress);
                if (base) {
                    printf("  module    %s  base %p\n", mod[0] ? mod : "(unnamed)", base);
                    printf("  RVA       0x%llx\n",
                           (unsigned long long)((char *)r->ExceptionAddress - (char *)base));
                }
                if (code == EXCEPTION_ACCESS_VIOLATION && r->NumberParameters >= 2) {
                    static const char *what[] = { "read", "write", "execute" };
                    ULONG_PTR kind = r->ExceptionInformation[0];
                    printf("  tried to  %s %p\n", kind < 3 ? what[kind] : "access",
                           (void *)r->ExceptionInformation[1]);
                }
                fflush(stdout);
                if (!ev.u.Exception.dwFirstChance) {
                    printf("fatal: the program did not handle this one\n");
                    fflush(stdout);
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED);
                    break;
                }
            }
        }
        else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            printf("process exited, code %lu\n", ev.u.ExitProcess.dwExitCode);
            fflush(stdout);
            break;
        }
        else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            cont = DBG_CONTINUE;
        }
        else {
            cont = DBG_CONTINUE;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
