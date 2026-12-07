/*
 * On-CPU demo: two fixed call chains run in turn, work 2:1.
 *
 *   main → path_a_outer → path_a_middle → path_a_leaf   (2 units of work)
 *   main → path_b_outer → path_b_middle → path_b_leaf   (1 unit of work)
 *
 * Expected: in the on-cpu graph both chains appear whole and in order, samples about 2:1.
 */
#include <stdio.h>
#include "demo.h"

#define UNIT (20ULL * 1000 * 1000) /* iterations per unit of work */

volatile uint64_t sink;

NOINLINE uint64_t path_a_leaf(uint64_t s)   { return burn(2 * UNIT, s); }
NOINLINE uint64_t path_a_middle(uint64_t s) { return path_a_leaf(s) + 1; }
NOINLINE uint64_t path_a_outer(uint64_t s)  { return path_a_middle(s) + 1; }

NOINLINE uint64_t path_b_leaf(uint64_t s)   { return burn(UNIT, s); }
NOINLINE uint64_t path_b_middle(uint64_t s) { return path_b_leaf(s) + 1; }
NOINLINE uint64_t path_b_outer(uint64_t s)  { return path_b_middle(s) + 1; }

int main(int argc, char **argv)
{
	double end = now_sec() + run_seconds(argc, argv);
	uint64_t s = 1;
	while (now_sec() < end) {
		s = path_a_outer(s);
		s = path_b_outer(s);
	}
	sink = s;
	return 0;
}
