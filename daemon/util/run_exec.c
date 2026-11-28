#include "pwn4cd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/wait.h>

/*
 * util_run_exec — Fork and execve(argv) with no shell, bounded timeout.
 * Returns the child's exit status (0 = success, >0 = error, -1 = fork/timeout).
 * Unlike util_run_cmd, this never invokes /bin/sh -c.
 */
int util_run_exec(char *const argv[], int timeout_secs)
{
    pid_t pid;
    int   status;
    int   waited;
    struct timespec ts;

    if (!argv || !argv[0]) {
        return -1;
    }

    if (timeout_secs < 1) {
        timeout_secs = 1;
    }

    pid = fork();
    if (pid < 0) {
        util_log("exec", "fork failed: %s", strerror(errno));
        return -1;
    }

    if (pid == 0) {
        /* child: direct execve, no shell */
        execve(argv[0], argv, NULL);
        /*
         * execve() does not search PATH, so a bare program name such as
         * "iw" only works here through execvp() (still no shell involved).
         * Absolute/relative paths keep the plain execve() behaviour.
         */
        if (strchr(argv[0], '/') == NULL) {
            execvp(argv[0], argv);
        }
        /* If exec returns, it failed */
        _exit(127);
    }

    /* parent: poll with timeout */
    ts.tv_sec  = 0;
    ts.tv_nsec = 100L * 1000L * 1000L; /* 100ms poll interval */

    for (waited = 0; waited < timeout_secs * 10; waited++) {
        pid_t r;
        int   st = 0;
        do {
            r = waitpid(pid, &st, WNOHANG);
        } while (r < 0 && errno == EINTR);

        if (r == pid) {
            if (WIFEXITED(st)) {
                return WEXITSTATUS(st);
            }
            if (WIFSIGNALED(st)) {
                return 128 + WTERMSIG(st);
            }
            return -1;
        }
        /* still running — sleep 100ms */
        nanosleep(&ts, NULL);
    }

    /* timeout: kill it */
    util_log("exec", "timeout killing pid %d", (int)pid);
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return -1;
}
