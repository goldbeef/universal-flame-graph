/*
 * C++ demangling demo: namespaces, member functions and templates.
 *
 *   main → ufg::Engine::run_a → ufg::Worker<2>::spin   2 units of work
 *   main → ufg::Engine::run_b → ufg::Worker<1>::spin   1 unit of work
 *
 * Expected (default --demangle short): the readable names above, not _ZN3ufg6Engine5run_aEv and such;
 * with --demangle full, parameter lists too, such as ufg::Engine::run_a().
 * Language features only, no libstdc++ (the cross sysroot does not have it).
 */
#include "demo.h"

namespace ufg {

template <int N>
struct Worker {
	NOINLINE long spin(long seed) { return burn(N * 20000000L, seed); }
};

class Engine {
public:
	NOINLINE long run_a(long seed) { return a_.spin(seed) + 1; }
	NOINLINE long run_b(long seed) { return b_.spin(seed) + 1; }

private:
	Worker<2> a_;
	Worker<1> b_;
};

} // namespace ufg

int main(int argc, char **argv)
{
	ufg::Engine e;
	double end = now_sec() + run_seconds(argc, argv);
	long seed = 1;
	while (now_sec() < end) {
		seed = e.run_a(seed);
		seed = e.run_b(seed);
	}
	return (int)(seed & 1);
}
