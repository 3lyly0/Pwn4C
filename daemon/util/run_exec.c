#include "pwn4cd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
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

extern char **environ;

static void util_child_init(util_child_t *ch)
{
    if (ch->stdout_fd >= 0) {
        close(ch->stdout_fd);
    }
    ch->pid = 0;
    ch->stdout_fd = -1;
    ch->exit_code = -1;
    ch->timed_out = false;
}

int util_spawn_argv(util_child_t *ch, char *const argv[], bool capture_stdout)
{
    int pipes[2];
    pid_t pid;

    if (!ch || !argv || !argv[0]) {
        return -1;
    }
    pipes[0] = -1;
    pipes[1] = -1;
    util_child_init(ch);

    if (capture_stdout && pipe(pipes) < 0) {
        util_log("exec", "pipe: %s", strerror(errno));
        return -1;
    }
    if (capture_stdout) {
        /* Keep unrelated children from inheriting the pipe ends. The dup2 in
         * the child clears CLOEXEC on fd 1, so stdout still reaches us. */
        (void)fcntl(pipes[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(pipes[1], F_SETFD, FD_CLOEXEC);
    }

    pid = fork();
    if (pid < 0) {
        util_log("exec", "fork failed: %s", strerror(errno));
        if (pipes[0] >= 0) { close(pipes[0]); }
        if (pipes[1] >= 0) { close(pipes[1]); }
        return -1;
    }

    if (pid == 0) {
        if (capture_stdout) {
            close(pipes[0]);
            if (dup2(pipes[1], STDOUT_FILENO) < 0) {
                _exit(127);
            }
            close(pipes[1]);
        }
        execve(argv[0], argv, environ);
        if (strchr(argv[0], '/') == NULL) {
            execvp(argv[0], argv);
        }
        _exit(127);
    }

    if (capture_stdout) {
        int flags;
        close(pipes[1]);
        flags = fcntl(pipes[0], F_GETFL, 0);
        if (flags >= 0) {
            (void)fcntl(pipes[0], F_SETFL, flags | O_NONBLOCK);
        }
        ch->stdout_fd = pipes[0];
    }
    ch->pid = pid;
    return 0;
}

int util_spawn_shell(util_child_t *ch, const char *cmd)
{
    char bin[] = "/bin/sh";
    char flag[] = "-c";
    char *argv[4];

    if (!cmd) {
        return -1;
    }
    argv[0] = bin;
    argv[1] = flag;
    argv[2] = (char *)cmd;
    argv[3] = NULL;
    return util_spawn_argv(ch, argv, false);
}

int util_child_poll(util_child_t *ch, int timeout_ms, int64_t started_ms)
{
    int st = 0;
    pid_t r;

    if (!ch || ch->pid <= 0) {
        return -1;
    }
    do {
        r = waitpid(ch->pid, &st, WNOHANG);
    } while (r < 0 && errno == EINTR);

    if (r == ch->pid) {
        if (WIFEXITED(st)) {
            ch->exit_code = WEXITSTATUS(st);
        } else if (WIFSIGNALED(st)) {
            ch->exit_code = 128 + WTERMSIG(st);
        } else {
            ch->exit_code = -1;
        }
        ch->pid = 0;
        return 1;
    }
    if (r < 0) {
        ch->exit_code = -1;
        ch->pid = 0;
        return 1;
    }
    if (timeout_ms > 0
        && (util_monotonic_ms() - started_ms) >= (int64_t)timeout_ms) {
        ch->timed_out = true;
        kill(ch->pid, SIGKILL);
        do {
            r = waitpid(ch->pid, &st, 0);
        } while (r < 0 && errno == EINTR);
        ch->exit_code = -1;
        ch->pid = 0;
        return 1;
    }
    return 0;
}

void util_child_release(util_child_t *ch)
{
    int st = 0;
    pid_t r;

    if (!ch) {
        return;
    }
    if (ch->pid > 0) {
        kill(ch->pid, SIGKILL);
        do {
            r = waitpid(ch->pid, &st, 0);
        } while (r < 0 && errno == EINTR);
        ch->pid = 0;
    }
    if (ch->stdout_fd >= 0) {
        close(ch->stdout_fd);
        ch->stdout_fd = -1;
    }
}

int util_child_read(util_child_t *ch, char *buf, size_t *len, size_t cap)
{
    if (!ch || ch->stdout_fd < 0 || !buf || !len || cap < 2) {
        return -1;
    }
    while (*len + 1 < cap) {
        ssize_t n = read(ch->stdout_fd, buf + *len, cap - 1 - *len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                buf[*len] = '\0';
                return 0;
            }
            return -1;
        }
        if (n == 0) {
            buf[*len] = '\0';
            return 0;
        }
        *len += (size_t)n;
        buf[*len] = '\0';
    }
    return 0;
}

int util_spawn_detached_argv(char *const argv[])
{
    pid_t pid;

    if (!argv || !argv[0]) {
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        util_log("exec", "fork failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        FILE *sink;
        (void)setsid();
        sink = freopen("/dev/null", "w", stdout);
        sink = freopen("/dev/null", "w", stderr);
        (void)sink;
        execvp(argv[0], argv);
        _exit(127);
    }
    return (int)pid;
}
