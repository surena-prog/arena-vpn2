/*
 * supervise.c — stop / parent-death / status-file handling for the privileged
 * Advanced-mode engine. See supervise.h for the protocol.
 */
#include "platform.h"
#include "supervise.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
  #include <unistd.h>

#ifdef _WIN32
  #include <io.h>
#else
  #include <fcntl.h>
  #include <sys/stat.h>
#endif

static char g_stop_path[1100];
static long g_parent_pid = 0;
static sup_teardown_fn g_teardown = NULL;
static sup_teardown_fn g_report = NULL;
static int g_report_every = 0;
static volatile sig_atomic_t g_signalled = 0;

int sup_redirect_output(const char *status_file) {
#ifdef _WIN32
  if (!freopen(status_file, "w", stdout)) return -1;
  if (_dup2(_fileno(stdout), _fileno(stderr)) != 0) return -1;
#else
  /* The engine runs as root but the path comes from the unprivileged app, so
   * opening it is a privilege boundary. O_NOFOLLOW stops a planted *symlink*;
   * it says nothing about a *hardlink*, because that is not something open()
   * resolves -- it is the same inode under another name. Without the check
   * below, a user who can link a root-owned file (same filesystem with
   * fs.protected_hardlinks=0, or a file they own that root also touches) could
   * have O_TRUNC erase it with our privileges.
   *
   * So: open without O_TRUNC, inspect the inode we actually got, and only then
   * truncate. A file this process already owns, with a link count of one, is
   * the only shape a status file has; anything else is refused and reported
   * rather than silently written through. */
  int fd = open(status_file, O_WRONLY | O_CREAT | O_NOFOLLOW, 0644);
  if (fd < 0) return -1;
  struct stat st;
  /* The link count is only half of it. A hardlink is refused here, but so is
   * the simpler attack: the app does not have to *link* anything if it can
   * simply *name* a file that already exists -- /etc/passwd has one link and is
   * a regular file. The ownership check is what turns "any path I can name"
   * into "a file I own", and it is the one that actually bounds the write.
   *
   * The ownership check below is written for the setuid shape only, and that is
   * deliberate: under sudo-style elevation getuid() is still the invoking user,
   * so "the file must be owned by getuid()" means "a file this user could
   * already have written".
   *
   * It is NOT correct under pkexec, which starts the child with uid=0 *and*
   * euid=0: getuid() is then 0, and the check would demand the file be
   * root-owned -- rejecting the app's own status file and breaking the engine.
   * So it is skipped there. That leaves pkexec without an ownership bound, which
   * is a real gap and is recorded rather than papered over: closing it needs the
   * invoking uid, and pkexec does not pass it to the child. */
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
    close(fd);
    return -1;
  }
  if (geteuid() == 0 && getuid() != 0 && st.st_uid != getuid()) {
    close(fd);
    return -1;
  }
  if (fchmod(fd, 0600) != 0) {
    close(fd);
    return -1;
  }
  if (ftruncate(fd, 0) != 0) {
    close(fd);
    return -1;
  }
  fflush(stdout);
  if (dup2(fd, 1) < 0 || dup2(fd, 2) < 0) { close(fd); return -1; }
  close(fd);
#endif
  setvbuf(stderr, NULL, _IONBF, 0);
  return 0;
}

static int file_exists(const char *p) {
  FILE *f = fopen(p, "rb");
  if (!f) return 0;
  fclose(f);
  return 1;
}

static int parent_alive(long pid) {
#ifdef _WIN32
  HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
  if (!h) return GetLastError() == ERROR_ACCESS_DENIED; /* exists, just not ours */
  DWORD r = WaitForSingleObject(h, 0);
  CloseHandle(h);
  return r == WAIT_TIMEOUT;
#else
  return kill((pid_t)pid, 0) == 0 || errno == EPERM;
#endif
}

#ifndef _WIN32
static void on_signal(int sig) { (void)sig; g_signalled = 1; }
#endif

static void *watchdog(void *arg) {
  (void)arg;
  uint64_t last = now_ms();
  for (;;) {
    sleep_ms(250);
    if (g_signalled) break;
    if (g_parent_pid > 0 && !parent_alive(g_parent_pid)) break;
    if (g_stop_path[0] && file_exists(g_stop_path)) break;
    if (g_report && g_report_every > 0 && now_ms() - last >= (uint64_t)g_report_every) {
      last = now_ms();
      g_report();
    }
  }
  if (g_teardown) g_teardown();
  if (g_report) g_report();
  if (g_stop_path[0]) remove(g_stop_path);
  printf("{\"type\":\"stopped\"}\n");
  fflush(stdout);
#ifdef _WIN32
  ExitProcess(0); /* closes the WinDivert handle, which detaches the filter */
#else
  _exit(0);       /* the kernel drops the NFQUEUE binding with our socket */
#endif
  return NULL;
}

void sup_set_report(sup_teardown_fn report, int every_ms) {
  g_report = report;
  g_report_every = every_ms > 0 ? every_ms : 0;
}

int sup_start(const char *status_file, long parent_pid, sup_teardown_fn teardown) {
  g_parent_pid = parent_pid;
  g_teardown = teardown;
  g_stop_path[0] = '\0';
  if (status_file && status_file[0])
    snprintf(g_stop_path, sizeof(g_stop_path), "%s.stop", status_file);
#ifndef _WIN32
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGHUP, &sa, NULL);
#endif
  return thread_spawn(watchdog, NULL, 64 * 1024);
}
