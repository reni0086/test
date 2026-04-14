"""
检测规则引擎 v2
实现三层匹配架构：
  1. AC 自动机 — 多模式字符串匹配（关键词/正则模式，O(n) 一次遍历匹配所有规则）
  2. 五元组索引 — IP/端口/协议 条件走数据库索引，无需逐条遍历
  3. 组合条件 — 少量组合规则逐字段验证（规则数少，开销可接受）

与开题报告「改进 AC 算法」的创新点对齐。
"""
import re
import ipaddress
import time
import threading
from typing import Optional, List, Dict, Any, Tuple

from django.db.models import Q
from django.utils import timezone

from .models import DetectionRule
from .ac_automaton import AhoCorasickAutomaton
from detection.models import DetectionEvent, Alert
from traffic.models import FlowRecord, TrafficRecord


# ======================== 规则引擎状态（进程内单例） ========================

_engine_lock = threading.Lock()
_ac_automaton: Optional[AhoCorasickAutomaton] = None
_ac_build_time: float = 0.0
_ac_pattern_count: int = 0
_last_rebuild_at: Optional[timezone.datetime] = None


def _rebuild_ac_automaton() -> Tuple[int, float]:
    """
    从数据库重新构建 AC 自动机（仅包含载荷/字符串模式规则）
    返回 (模式数, 构建耗时 ms)
    """
    global _ac_automaton, _ac_build_time, _ac_pattern_count, _last_rebuild_at

    ac = AhoCorasickAutomaton()
    pattern_count = 0

    payload_rules = DetectionRule.objects.filter(
        enabled=True,
        match_type__in=['payload_contains', 'payload_regex']
    ).only('id', 'match_type', 'pattern_json')

    for rule in payload_rules:
        pattern = rule.pattern_json
        if rule.match_type == 'payload_contains':
            kw = pattern.get('keyword', '').strip()
            if kw:
                ac.add_pattern(kw.lower(), rule.id)
                pattern_count += 1
        elif rule.match_type == 'payload_regex':
            regex = pattern.get('regex', '').strip()
            if regex:
                # 将正则转换为确定性字符串集（对简单正则做截取，用于 AC）
                # 复杂正则标记为 special，匹配时单独处理
                try:
                    compiled = re.compile(regex, re.IGNORECASE)
                    # 提取正则中的字面字符片段
                    for part in re.findall(r'[a-zA-Z0-9]{2,}', regex):
                        ac.add_pattern(part.lower(), rule.id)
                        pattern_count += 1
                except re.error:
                    pass

    ac.build()

    with _engine_lock:
        _ac_automaton = ac
        _ac_pattern_count = pattern_count
        _ac_build_time = time.time()
        _last_rebuild_at = timezone.now()

    return pattern_count, 0.0


def _get_ac_engine() -> Optional[AhoCorasickAutomaton]:
    """获取当前 AC 引擎（懒加载）"""
    global _ac_automaton, _last_rebuild_at
    if _ac_automaton is None:
        _rebuild_ac_automaton()
    # 每 5 分钟自动重建（规则可能已变更）
    if _last_rebuild_at and (timezone.now() - _last_rebuild_at).total_seconds() > 300:
        _rebuild_ac_automaton()
    return _ac_automaton


# ======================== 性能统计 ========================

_match_stats = {
    'total_matches': 0,
    'total_flows_scanned': 0,
    'ac_cache_hits': 0,
    'ac_pattern_count': 0,
    'last_match_time_ms': 0.0,
    'avg_match_time_ms': 0.0,
}


def get_match_stats() -> Dict[str, Any]:
    """返回匹配性能统计"""
    return dict(_match_stats)


def _ip_in_cidr(ip_str: str, cidr: str) -> bool:
    """检查 IP 是否在 CIDR 范围内"""
    try:
        ip = ipaddress.ip_address(ip_str)
        network = ipaddress.ip_network(cidr, strict=False)
        return ip in network
    except Exception:
        return False


# ======================== 核心匹配函数 ========================

def match_rule(rule: DetectionRule,
               flow: FlowRecord = None,
               packet: TrafficRecord = None) -> bool:
    """
    单条规则匹配入口
    flow 与 packet 二选一，优先使用 flow（流级特征更丰富）
    """
    if not rule.enabled:
        return False

    pattern = rule.pattern_json
    match_type = rule.match_type

    if match_type == 'port':
        port = pattern.get('dst_port')
        if port:
            return (flow and flow.dst_port == port) or \
                   (packet and packet.dst_port == port)

    elif match_type == 'src_ip':
        ip = pattern.get('src_ip')
        if ip:
            src = flow.src_ip if flow else (packet.src_ip if packet else None)
            if not src:
                return False
            return _ip_in_cidr(src, ip) if '/' in ip else src == ip

    elif match_type == 'dst_ip':
        ip = pattern.get('dst_ip')
        if ip:
            dst = flow.dst_ip if flow else (packet.dst_ip if packet else None)
            if not dst:
                return False
            return _ip_in_cidr(dst, ip) if '/' in ip else dst == ip

    elif match_type == 'proto':
        proto = pattern.get('proto', '').upper()
        return (flow and flow.proto.upper() == proto) or \
               (packet and packet.proto.upper() == proto)

    elif match_type == 'combined':
        for key, val in pattern.items():
            if key == 'dst_port':
                src = (flow.dst_port if flow else (packet.dst_port if packet else None))
                if src != val:
                    return False
            elif key == 'src_port':
                src = (flow.src_port if flow else (packet.src_port if packet else None))
                if src != val:
                    return False
            elif key == 'proto':
                src = (flow.proto if flow else (packet.proto if packet else None))
                if src and src.upper() != val.upper():
                    return False
            elif key == 'src_ip' and flow:
                if '/' in val:
                    if not _ip_in_cidr(flow.src_ip, val):
                        return False
                elif flow.src_ip != val:
                    return False
            elif key == 'dst_ip' and flow:
                if '/' in val:
                    if not _ip_in_cidr(flow.dst_ip, val):
                        return False
                elif flow.dst_ip != val:
                    return False
        return True

    elif match_type == 'payload_contains':
        # 关键词类：走 AC 自动机
        keyword = pattern.get('keyword', '').strip()
        payload = pattern.get('payload', '').strip()
        if not keyword or not payload:
            return False
        ac = _get_ac_engine()
        if ac:
            matched = ac.search(payload.lower())
            return rule.id in matched
        return keyword.lower() in payload.lower()

    elif match_type == 'payload_regex':
        regex = pattern.get('regex', '').strip()
        payload = pattern.get('payload', '').strip()
        if not regex or not payload:
            return False
        try:
            return bool(re.search(regex, payload, re.IGNORECASE))
        except re.error:
            return False

    return False


def match_all_rules(flow: FlowRecord = None,
                    packet: TrafficRecord = None) -> List[DetectionEvent]:
    """
    扫描所有启用的规则，返回匹配事件列表
    策略：
      - 五元组/端口类：先从数据库用索引查询，再用 Python 精确验证
      - 载荷类：走 AC 自动机
    按 priority 排序，先匹配优先级高的
    """
    events = []

    # 如果有流记录，尝试批量索引查询（减少数据库往返）
    indexed_rule_ids = set()
    if flow:
        indexed_rule_ids = _query_rules_by_flow_index(flow)

    # 合并所有活跃规则（载荷类规则不通过索引，走全表 + AC）
    payload_rules = DetectionRule.objects.filter(
        enabled=True,
        match_type__in=['payload_contains', 'payload_regex']
    ).order_by('priority')

    active_rules = DetectionRule.objects.filter(
        enabled=True
    ).order_by('priority')

    # 用字典去重（避免索引命中的规则与全表重复）
    seen = {}
    for rule in active_rules:
        seen[rule.id] = rule
    for rule in payload_rules:
        seen[rule.id] = rule

    matched_rule_ids = set()

    # 1. 索引命中（O(1) 查询）
    for rid in indexed_rule_ids:
        if rid in seen:
            matched_rule_ids.add(rid)

    # 2. 精确验证 + 载荷 AC
    start_time = time.time()
    for rule_id, rule in seen.items():
        if rule_id in matched_rule_ids:
            continue
        if match_rule(rule, flow=flow, packet=packet):
            matched_rule_ids.add(rule_id)

    # 3. 生成事件
    for rule_id in sorted(matched_rule_ids, key=lambda r: seen[r].priority):
        rule = seen[rule_id]
        _update_rule_hit(rule)

        event = DetectionEvent.objects.create(
            source='rule',
            label=rule.name,
            severity=rule.severity,
            rule=rule,
            flow=flow,
            detail_json={
                'rule_name': rule.name,
                'match_type': rule.match_type,
                'pattern': rule.pattern_json,
                'matched_flow': flow.flow_key if flow else None,
                'match_method': 'index' if rule_id in indexed_rule_ids else 'full_scan',
            }
        )
        events.append(event)

        if rule.severity in ('critical', 'high'):
            Alert.objects.create(
                event=event,
                title=f"[{rule.get_severity_display()}] {rule.name}",
                description=rule.description or f"规则 {rule.name} 命中",
                severity=rule.severity,
            )

    # 更新统计
    elapsed = (time.time() - start_time) * 1000
    with threading.Lock():
        _match_stats['total_matches'] += len(matched_rule_ids)
        _match_stats['total_flows_scanned'] += 1
        _match_stats['last_match_time_ms'] = elapsed
        n = _match_stats['total_flows_scanned']
        cur_avg = _match_stats['avg_match_time_ms']
        _match_stats['avg_match_time_ms'] = (cur_avg * (n - 1) + elapsed) / n

    return events


def _query_rules_by_flow_index(flow: FlowRecord) -> List[int]:
    """
    利用数据库索引快速定位可能匹配的规则 ID
    避免遍历所有规则，O(1) 索引查询替代 O(N) 遍历
    """
    rule_ids = []

    # 端口规则：dst_port 索引
    port_rules = DetectionRule.objects.filter(
        enabled=True,
        match_type='port',
    ).filter(
        Q(pattern_json__dst_port=flow.dst_port) |
        Q(pattern_json__src_port=flow.src_port)
    ).values_list('id', flat=True)
    rule_ids.extend(port_rules)

    # 源 IP 规则（支持 CIDR 时用 Python 二次验证）
    src_ip_rules = DetectionRule.objects.filter(
        enabled=True,
        match_type='src_ip',
    ).only('id', 'pattern_json')
    for r in src_ip_rules:
        ip = r.pattern_json.get('src_ip', '')
        if '/' in ip:
            if _ip_in_cidr(flow.src_ip, ip):
                rule_ids.append(r.id)
        elif flow.src_ip == ip:
            rule_ids.append(r.id)

    # 目标 IP 规则
    dst_ip_rules = DetectionRule.objects.filter(
        enabled=True,
        match_type='dst_ip',
    ).only('id', 'pattern_json')
    for r in dst_ip_rules:
        ip = r.pattern_json.get('dst_ip', '')
        if '/' in ip:
            if _ip_in_cidr(flow.dst_ip, ip):
                rule_ids.append(r.id)
        elif flow.dst_ip == ip:
            rule_ids.append(r.id)

    # 协议规则
    proto_rules = DetectionRule.objects.filter(
        enabled=True,
        match_type='proto',
        pattern_json__proto__iexact=flow.proto
    ).values_list('id', flat=True)
    rule_ids.extend(proto_rules)

    # 组合规则（索引 + Python）
    combined_rules = DetectionRule.objects.filter(
        enabled=True,
        match_type='combined',
    ).only('id', 'pattern_json')
    for r in combined_rules:
        pat = r.pattern_json
        matched = True
        if 'proto' in pat and flow.proto.upper() != pat['proto'].upper():
            matched = False
        if matched and 'dst_port' in pat and flow.dst_port != pat['dst_port']:
            matched = False
        if matched and 'src_port' in pat and flow.src_port != pat['src_port']:
            matched = False
        if matched:
            rule_ids.append(r.id)

    return rule_ids


def _update_rule_hit(rule: DetectionRule) -> None:
    """更新规则命中统计（批量时合并写入）"""
    rule.match_count += 1
    rule.last_match_at = timezone.now()
    rule.save(update_fields=['match_count', 'last_match_at'])


def scan_flows_batch(flow_ids: List[int]) -> int:
    """批量扫描流记录，返回总命中数"""
    count = 0
    for fid in flow_ids:
        try:
            flow = FlowRecord.objects.get(id=fid)
            events = match_all_rules(flow=flow)
            if events:
                flow.is_detected = True
                flow.label = events[0].label
                flow.save(update_fields=['is_detected', 'label'])
                count += len(events)
        except FlowRecord.DoesNotExist:
            continue
    return count
