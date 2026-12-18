/*
 * Minimal POSIX getopt() implementation for platforms without <getopt.h> (e.g. Windows).
 */

#include <stdio.h>
#include <string.h>

char *optarg = NULL;
int optind = 1;
int opterr = 1;
int optopt = '?';

static int optpos = 1;

int
getopt(int argc, char * const argv[], const char *optstring)
{
    int c;
    const char *oli;

    if (optind >= argc || argv[optind] == NULL ||
        argv[optind][0] != '-' || argv[optind][1] == '\0') {
        return -1;
    }

    if (argv[optind][1] == '-' && argv[optind][2] == '\0') {
        optind++;
        optpos = 1;
        return -1;
    }

    c = (unsigned char)argv[optind][optpos];
    optopt = c;
    oli = strchr(optstring, c);

    if (c == ':' || oli == NULL) {
        if (opterr && *optstring != ':') {
            fprintf(stderr, "%s: illegal option -- %c\n", argv[0], c);
        }
        if (argv[optind][++optpos] == '\0') {
            optind++;
            optpos = 1;
        }
        return '?';
    }

    if (oli[1] == ':') {
        if (argv[optind][optpos + 1] != '\0') {
            optarg = &argv[optind][optpos + 1];
            optind++;
            optpos = 1;
        } else if (optind + 1 < argc) {
            optarg = argv[optind + 1];
            optind += 2;
            optpos = 1;
        } else {
            optpos = 1;
            optind++;
            if (*optstring == ':') {
                return ':';
            }
            if (opterr) {
                fprintf(stderr, "%s: option requires an argument -- %c\n", argv[0], c);
            }
            return '?';
        }
    } else {
        optarg = NULL;
        if (argv[optind][++optpos] == '\0') {
            optind++;
            optpos = 1;
        }
    }

    return c;
}
