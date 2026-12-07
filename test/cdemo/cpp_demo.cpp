/*
 * C++ 符号还原（demangle）演示：命名空间、类成员函数与模板。
 *
 *   main → ufg::Engine::run_a → ufg::Worker<2>::spin   2 份计算
 *   main → ufg::Engine::run_b → ufg::Worker<1>::spin   1 份计算
 *
 * 期望（默认 --demangle short）：火焰图中是上面的可读名字，而不是 _ZN3ufg6Engine5run_aEv 之类；
 * --demangle full 时带参数列表，如 ufg::Engine::run_a()。
 * 只用语言特性、不依赖 libstdc++（交叉编译用的 sysroot 中没有它）。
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
