/* A synthetic telemetry export. Compile the generator, index and tests
 * separately. A candidate changes which samples own a boundary bucket. */
enum { N = 65536, BINS = 128 };
typedef struct {
    unsigned short key;
    unsigned short latency;
} sample;

void generate(sample *rows, unsigned seed);
void index_rows(sample *rows, sample *sorted, unsigned *counts);

#if defined(GENERATOR)
void generate(sample *rows, unsigned seed) {
    for (unsigned i = 0; i < N; ++i) {
        seed = seed * 1664525u + 1013904223u;
        rows[i].key = (seed >> 17) & 4095;
        rows[i].latency = seed >> 16;
    }
}
#elif defined(INDEX)
static unsigned bucket(unsigned key) {
    return (key / 32) % BINS;
}

void index_rows(sample *rows, sample *sorted, unsigned *counts) {
    unsigned next[BINS];
    for (unsigned k = 0; k < BINS; ++k)
        counts[k] = 0;
    for (unsigned i = 0; i < N; ++i)
        ++counts[bucket(rows[i].key)];
    unsigned offset = 0;
    for (unsigned k = 0; k < BINS; ++k) {
        next[k] = offset;
        offset += counts[k];
    }
    for (unsigned i = 0; i < N; ++i)
        sorted[next[bucket(rows[i].key)]++] = rows[i];
}
#else
static sample rows[N], sorted[N];

/* Independent reference for the bucket and multiset checks. */
int test(void) {
    unsigned counts[BINS], mismatches = 0;
    for (unsigned seed = 0; seed < 32; ++seed) {
        unsigned long expected = 0, observed = 0;
        generate(rows, seed);
        index_rows(rows, sorted, counts);
        for (unsigned i = 0; i < N; ++i)
            expected += rows[i].latency;
        unsigned cursor = 0;
        for (unsigned k = 0; k < BINS; ++k) {
            for (unsigned i = 0; i < counts[k]; ++i) {
                if (cursor >= N)
                    return 41;
                mismatches += (sorted[cursor].key >> 5) != k;
                observed += sorted[cursor++].latency;
            }
        }
        if (cursor != N || expected != observed)
            return 41;
    }
    return mismatches ? 41 : 42;
}

__asm__(".global _start\n_start: call test; mov %eax,%edi; mov $60,%eax; syscall");
#endif
