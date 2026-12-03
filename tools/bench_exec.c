/*
 * Measure warm process launches for a before/after comparison on macOS.
 *
 * cc -O2 -o bench_exec tools/bench_exec.c && ./bench_exec
 */

#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>

#define BATCHES 31
#define LAUNCHES 500

extern char **environ;

static double batch(int count) {
	char *argv[] = {"/usr/bin/true", NULL};
	uint64_t start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
	for (int i = 0; i < count; i++) {
		pid_t pid;
		int status;
		int error = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
		if (error != 0) {
			fprintf(stderr, "posix_spawn: %s\n", strerror(error));
			exit(1);
		}
		if (waitpid(pid, &status, 0) != pid || status != 0) {
			fprintf(stderr, "launch failed\n");
			exit(1);
		}
	}
	return (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start) / 1000.0 / count;
}

static int compare(const void *a, const void *b) {
	double x = *(const double *)a, y = *(const double *)b;
	return (x > y) - (x < y);
}

int main(void) {
	double samples[BATCHES];
	batch(LAUNCHES);
	for (int i = 0; i < BATCHES; i++)
		samples[i] = batch(LAUNCHES);
	qsort(samples, BATCHES, sizeof(samples[0]), compare);
	printf("Microseconds per launch, %d batches of %d:\n", BATCHES, LAUNCHES);
	printf("Minimum: %.1f  Quartiles: %.1f %.1f %.1f  Maximum: %.1f\n", samples[0],
		   samples[BATCHES / 4], samples[BATCHES / 2], samples[BATCHES * 3 / 4], samples[BATCHES - 1]);
	return 0;
}
