"""
tests.test_engine
规则引擎核心逻辑测试：AC 自动机 + 匹配函数
"""
import pytest
import os
import sys
import django

# 手动配置 Django settings
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ids_system.settings')

try:
    django.setup()
except Exception:
    pass


class MockFlow:
    """模拟 FlowRecord，用于引擎测试"""
    def __init__(self, **kwargs):
        self.src_ip = kwargs.get('src_ip', '192.168.1.10')
        self.dst_ip = kwargs.get('dst_ip', '10.0.0.5')
        self.src_port = kwargs.get('src_port', 12345)
        self.dst_port = kwargs.get('dst_port', 80)
        self.proto = kwargs.get('proto', 'TCP')
        self.flow_key = 'test_flow_key_001'
        self.packet_count = 10
        self.total_byte_count = 1024
        self.to_feature_vector = lambda: [1.0] * 30


class MockRule:
    """模拟 DetectionRule"""
    def __init__(self, rule_id=1, name='Test Rule', match_type='port',
                 pattern=None, severity='medium', enabled=True, priority=100):
        self.id = rule_id
        self.name = name
        self.match_type = match_type
        self.pattern_json = pattern or {'dst_port': 80}
        self.severity = severity
        self.enabled = enabled
        self.priority = priority
        self.match_count = 0
        self.last_match_at = None

    def get_severity_display(self):
        return self.severity


# ===== Aho-Corasick 自动机测试 =====

def test_ac_basic():
    """测试 AC 自动机基本插入和构建"""
    from rules.engine import AhoCorasickAutomaton

    ac = AhoCorasickAutomaton()
    ac.add_pattern('abc', 1)
    ac.add_pattern('bcd', 2)
    ac.add_pattern('xyz', 3)
    ac.build()

    assert ac.search('abc') == [1]
    print('[PASS] test_ac_basic')


def test_ac_overlap():
    """测试 AC 自动机重叠模式匹配"""
    from rules.engine import AhoCorasickAutomaton

    ac = AhoCorasickAutomaton()
    ac.add_pattern('ab', 1)
    ac.add_pattern('abc', 2)
    ac.add_pattern('abcd', 3)
    ac.build()

    results = ac.search('abcde')
    # ab, abc 都应在 abcde 中匹配
    assert 1 in results
    assert 2 in results
    print('[PASS] test_ac_overlap')


def test_ac_multiple_matches():
    """测试 AC 自动机同文本多模式命中"""
    from rules.engine import AhoCorasickAutomaton

    ac = AhoCorasickAutomaton()
    ac.add_pattern('select', 10)
    ac.add_pattern('union', 11)
    ac.add_pattern('from', 12)
    ac.build()

    results = ac.search('select * from users where select')
    assert 10 in results  # select 出现两次
    assert 11 in results
    assert 12 in results
    print('[PASS] test_ac_multiple_matches')


def test_ac_no_match():
    """测试 AC 自动机无匹配"""
    from rules.engine import AhoCorasickAutomaton

    ac = AhoCorasickAutomaton()
    ac.add_pattern('hello', 1)
    ac.build()

    assert ac.search('world') == []
    print('[PASS] test_ac_no_match')


# ===== 匹配函数测试 =====

def test_match_rule_port_hit():
    """测试端口匹配规则命中"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='HTTP Port', match_type='port',
        pattern={'dst_port': 80}, enabled=True
    )
    flow = MockFlow(dst_port=80)

    assert match_rule(rule, flow=flow) is True
    print('[PASS] test_match_rule_port_hit')


def test_match_rule_port_miss():
    """测试端口匹配规则未命中"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='HTTP Port', match_type='port',
        pattern={'dst_port': 80}, enabled=True
    )
    flow = MockFlow(dst_port=443)

    assert match_rule(rule, flow=flow) is False
    print('[PASS] test_match_rule_port_miss')


def test_match_rule_disabled():
    """测试禁用规则不匹配"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='Disabled Rule', enabled=False
    )
    flow = MockFlow(dst_port=80)

    assert match_rule(rule, flow=flow) is False
    print('[PASS] test_match_rule_disabled')


def test_match_rule_proto():
    """测试协议匹配"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='TCP Proto', match_type='proto',
        pattern={'proto': 'TCP'}, enabled=True
    )
    tcp_flow = MockFlow(proto='TCP')
    udp_flow = MockFlow(proto='UDP')

    assert match_rule(rule, flow=tcp_flow) is True
    assert match_rule(rule, flow=udp_flow) is False
    print('[PASS] test_match_rule_proto')


def test_match_rule_src_ip():
    """测试源 IP 匹配（含 CIDR）"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='Internal IP', match_type='src_ip',
        pattern={'src_ip': '192.168.1.0/24'}, enabled=True
    )
    internal_flow = MockFlow(src_ip='192.168.1.100')
    external_flow = MockFlow(src_ip='8.8.8.8')

    assert match_rule(rule, flow=internal_flow) is True
    assert match_rule(rule, flow=external_flow) is False
    print('[PASS] test_match_rule_src_ip')


def test_match_rule_dst_ip():
    """测试目标 IP 匹配"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='Target IP', match_type='dst_ip',
        pattern={'dst_ip': '10.0.0.5'}, enabled=True
    )
    flow = MockFlow(dst_ip='10.0.0.5')
    other_flow = MockFlow(dst_ip='10.0.0.1')

    assert match_rule(rule, flow=flow) is True
    assert match_rule(rule, flow=other_flow) is False
    print('[PASS] test_match_rule_dst_ip')


def test_match_rule_combined():
    """测试组合条件匹配"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='TCP+80', match_type='combined',
        pattern={'proto': 'TCP', 'dst_port': 80}, enabled=True
    )
    flow_hit = MockFlow(proto='TCP', dst_port=80)
    flow_miss_proto = MockFlow(proto='UDP', dst_port=80)
    flow_miss_port = MockFlow(proto='TCP', dst_port=443)

    assert match_rule(rule, flow=flow_hit) is True
    assert match_rule(rule, flow=flow_miss_proto) is False
    assert match_rule(rule, flow=flow_miss_port) is False
    print('[PASS] test_match_rule_combined')


def test_match_rule_payload_contains():
    """测试载荷关键词包含匹配（AC 自动机）"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='SQL Injection', match_type='payload_contains',
        pattern={'keyword': 'select', 'payload': 'select * from users'},
        enabled=True
    )

    # 需要 mock _get_ac_engine 来返回测试引擎
    from rules import engine as eng_module
    orig_ac = eng_module._ac_automaton

    test_ac = eng_module.AhoCorasickAutomaton()
    test_ac.add_pattern('select', 1)
    test_ac.build()
    eng_module._ac_automaton = test_ac

    try:
        flow = MockFlow()
        assert match_rule(rule, flow=flow) is True
        print('[PASS] test_match_rule_payload_contains')
    finally:
        eng_module._ac_automaton = orig_ac


def test_match_rule_payload_regex():
    """测试正则匹配"""
    from rules.engine import match_rule

    rule = MockRule(
        rule_id=1, name='Command Exec', match_type='payload_regex',
        pattern={'regex': r'eval\s*\(', 'payload': 'demo'},
        enabled=True
    )
    flow = MockFlow()

    assert match_rule(rule, flow=flow) is True
    print('[PASS] test_match_rule_payload_regex')


def test_match_stats():
    """测试性能统计函数"""
    from rules.engine import get_match_stats

    stats = get_match_stats()
    assert isinstance(stats, dict)
    assert 'total_matches' in stats
    assert 'total_flows_scanned' in stats
    assert 'avg_match_time_ms' in stats
    print('[PASS] test_match_stats')


# ===== 运行所有测试 =====

if __name__ == '__main__':
    print('=' * 60)
    print('开始运行规则引擎测试...')
    print('=' * 60)

    tests = [
        test_ac_basic, test_ac_overlap, test_ac_multiple_matches, test_ac_no_match,
        test_match_rule_port_hit, test_match_rule_port_miss, test_match_rule_disabled,
        test_match_rule_proto, test_match_rule_src_ip, test_match_rule_dst_ip,
        test_match_rule_combined, test_match_rule_payload_contains,
        test_match_rule_payload_regex, test_match_stats,
    ]

    passed = 0
    failed = 0
    for test in tests:
        try:
            test()
            passed += 1
        except Exception as e:
            print(f'[FAIL] {test.__name__}: {e}')
            failed += 1

    print('=' * 60)
    print(f'测试完成：{passed} 通过，{failed} 失败')
    print('=' * 60)
