/* Native bionic probe: what does getrusage(RUSAGE_SELF) itself report on this
   device?  For the VMOS investigation of test_syscalls7 (ru_maxrss == 0). */
#include <stdio.h>
#include <sys/resource.h>
#include <string.h>
int main(void)
{
    struct rusage r;
    struct rusage c;
    int rc = getrusage(RUSAGE_SELF, &r);
    int rc2 = getrusage(RUSAGE_CHILDREN, &c);
    printf("rc=%d maxrss=%ld utime=%ld.%06ld stime=%ld.%06ld minflt=%ld majflt=%ld nvcsw=%ld nivcsw=%ld\n",
           rc, (long)r.ru_maxrss,
           (long)r.ru_utime.tv_sec, (long)r.ru_utime.tv_usec,
           (long)r.ru_stime.tv_sec, (long)r.ru_stime.tv_usec,
           (long)r.ru_minflt, (long)r.ru_majflt, (long)r.ru_nvcsw, (long)r.ru_nivcsw);
    printf("children rc=%d maxrss=%ld\n", rc2, (long)c.ru_maxrss);
    FILE *f = fopen("/proc/self/status", "r");
    if (f) { char line[256]; while (fgets(line, sizeof line, f)) if (strstr(line, "VmHWM") || strstr(line, "VmRSS")) fputs(line, stdout); fclose(f); }
    return 0;
}
