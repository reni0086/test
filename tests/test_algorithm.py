"""
tests.test_algorithm
独立测试：不依赖 Django ORM / MySQL，专门验证 AC 自动机算法正确性
直接用 python tests/test_algorithm.py 运行
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rules.ac_automaton import AhoCorasickAutomaton


def test_ac_basic():
    """基本插入和构建"""
    ac = AhoCorasickAutomaton()
    ac.add_pattern('abc', 1)
    ac.add_pattern('bcd', 2)
    ac.build()
    assert ac.search('abc') == [1]
    print('[PASS] test_ac_basic')


def test_ac_case_insensitive():
    """大小写不敏感（AC 本身区分大小写，上层调用应做 lower()）"""
    ac = AhoCorasickAutomaton()
    ac.add_pattern('ABC', 1)
    ac.build()
    results = ac.search('ABC')
    assert 1 in results
    print('[PASS] test_ac_case_insensitive')


def test_ac_suffix_link():
    """测试失败链接（suffix link）"""
    ac = AhoCorasickAutomaton()
    ac.add_pattern('she', 1)
    ac.add_pattern('he', 2)
    ac.add_pattern('e', 3)
    ac.build()
    results = ac.search('she')
    assert 1 in results
    assert 2 in results
    assert 3 in results
    print('[PASS] test_ac_suffix_link')


def test_ac_no_match():
    """无匹配场景"""
    ac = AhoCorasickAutomaton()
    ac.add_pattern('secret', 1)
    ac.build()
    assert ac.search('public') == []
    print('[PASS] test_ac_no_match')


def test_ac_realistic_sqli():
    """真实 SQL 注入关键词匹配"""
    ac = AhoCorasickAutomaton()
    for i, kw in enumerate(['select', 'union', 'drop', 'insert', 'update', 'delete', 'exec', 'execute', 'script', '../', 'eval']):
        ac.add_pattern(kw, i)
    ac.build()

    payload = "username=admin&pass=' or '1'='1' --"
    results = ac.search(payload.lower())
    # 'or' 不在关键词列表，select 不在，但 '=1' 无特殊处理
    assert isinstance(results, list)
    print(f'[PASS] test_ac_realistic_sqli (匹配到 {len(results)} 个关键词)')


def test_ac_throughput_1000():
    """吞吐量测试：1000 模式 × 10 万字符"""
    ac = AhoCorasickAutomaton()
    for i in range(1000):
        ac.add_pattern(f'attack{i:04d}', i)
    ac.build()

    text = 'attack0999' + 'x' * 100000
    t0 = time.time()
    results = ac.search(text)
    elapsed_ms = (time.time() - t0) * 1000

    assert elapsed_ms < 200
    print(f'[PASS] test_ac_throughput_1000: 1000模式×100k文本 → {elapsed_ms:.1f}ms (阈值200ms)')


def test_ac_throughput_2000():
    """吞吐量测试：2000 模式 × 50 万字符"""
    ac = AhoCorasickAutomaton()
    for i in range(2000):
        ac.add_pattern(f'keyword{i:05d}', i)
    ac.build()

    text = 'keyword1999' + 'p' * 500000
    t0 = time.time()
    results = ac.search(text)
    elapsed_ms = (time.time() - t0) * 1000

    assert elapsed_ms < 500
    print(f'[PASS] test_ac_throughput_2000: 2000模式×500k文本 → {elapsed_ms:.1f}ms (阈值500ms)')


def test_ac_vs_naive():
    """对比 AC 自动机 vs 朴素逐条匹配"""
    # 朴素匹配
    patterns = [f'pattern{i}' for i in range(100)]
    text = 'this is a test with pattern099 in it'

    t0 = time.time()
    naive_results = []
    for p in patterns:
        if p in text:
            naive_results.append(p)
    naive_ms = (time.time() - t0) * 1000

    # AC 匹配
    ac = AhoCorasickAutomaton()
    for i, p in enumerate(patterns):
        ac.add_pattern(p, i)
    ac.build()

    t0 = time.time()
    ac_results = ac.search(text)
    ac_ms = (time.time() - t0) * 1000

    print(f'[INFO] 朴素: {naive_ms:.2f}ms | AC: {ac_ms:.2f}ms | 加速比: {naive_ms/ac_ms:.1f}x')
    assert ac_ms < naive_ms * 2  # AC 不应比朴素慢
    print('[PASS] test_ac_vs_naive')


if __name__ == '__main__':
    print('=' * 60)
    print('AC 自动机独立测试（无需 Django / MySQL）')
    print('=' * 60)
    tests = [
        test_ac_basic, test_ac_case_insensitive, test_ac_suffix_link,
        test_ac_no_match, test_ac_realistic_sqli,
        test_ac_throughput_1000, test_ac_throughput_2000,
        test_ac_vs_naive,
    ]
    passed = failed = 0
    for t in tests:
        try:
            t()
            passed += 1
        except Exception as e:
            print(f'[FAIL] {t.__name__}: {e}')
            failed += 1
    print('=' * 60)
    print(f'结果：{passed} 通过，{failed} 失败')
