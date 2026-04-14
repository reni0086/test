"""
检测规则视图
"""
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.paginator import Paginator
from django.http import JsonResponse

from .models import DetectionRule
from .engine import match_all_rules, scan_flows_batch, get_match_stats
from audit.models import AuditLog


@login_required
def rule_list(request):
    """规则列表"""
    rules = DetectionRule.objects.all().order_by('priority', 'name')
    severity_filter = request.GET.get('severity', '')
    enabled_filter = request.GET.get('enabled', '')

    if severity_filter:
        rules = rules.filter(severity=severity_filter)
    if enabled_filter == '1':
        rules = rules.filter(enabled=True)
    elif enabled_filter == '0':
        rules = rules.filter(enabled=False)

    paginator = Paginator(rules, 30)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    return render(request, 'rules/rule_list.html', {
        'page_obj': page_obj,
        'total': paginator.count,
        'severity_filter': severity_filter,
        'enabled_filter': enabled_filter,
    })


@login_required
def rule_create(request):
    """创建规则"""
    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        match_type = request.POST.get('match_type', 'port')
        pattern_raw = request.POST.get('pattern_json', '{}').strip()
        severity = request.POST.get('severity', 'medium')
        description = request.POST.get('description', '')
        priority = int(request.POST.get('priority', 100))

        if not name:
            messages.error(request, '规则名称不能为空。')
            return redirect('rules:rule_create')

        try:
            import json
            pattern = json.loads(pattern_raw)
        except json.JSONDecodeError:
            messages.error(request, '匹配条件 JSON 格式错误。')
            return redirect('rules:rule_create')

        rule = DetectionRule.objects.create(
            name=name,
            match_type=match_type,
            pattern_json=pattern,
            severity=severity,
            description=description,
            priority=priority,
            created_by=request.user,
        )

        AuditLog.log(
            action='create',
            request=request,
            target_type='DetectionRule',
            target_id=rule.id,
            target_name=rule.name,
            detail=f"创建检测规则: {rule.name}",
        )

        messages.success(request, f'规则 "{rule.name}" 创建成功。')
        return redirect('rules:rule_list')

    return render(request, 'rules/rule_create.html')


@login_required
def rule_detail(request, pk):
    """规则详情"""
    rule = get_object_or_404(DetectionRule, id=pk)
    recent_events = rule.events.all().order_by('-created_at')[:20]
    return render(request, 'rules/rule_detail.html', {
        'rule': rule,
        'recent_events': recent_events,
    })


@login_required
def rule_update(request, pk):
    """更新规则"""
    rule = get_object_or_404(DetectionRule, id=pk)

    if request.method == 'POST':
        import json
        rule.name = request.POST.get('name', rule.name).strip()
        rule.match_type = request.POST.get('match_type', rule.match_type)
        rule.severity = request.POST.get('severity', rule.severity)
        rule.description = request.POST.get('description', rule.description)
        rule.priority = int(request.POST.get('priority', rule.priority))
        pattern_raw = request.POST.get('pattern_json', '{}').strip()
        try:
            rule.pattern_json = json.loads(pattern_raw)
        except json.JSONDecodeError:
            messages.error(request, 'JSON 格式错误。')
            return redirect('rules:rule_update', pk=pk)
        rule.save()

        AuditLog.log(
            action='update',
            request=request,
            target_type='DetectionRule',
            target_id=rule.id,
            target_name=rule.name,
            detail=f"更新检测规则: {rule.name}",
        )

        messages.success(request, f'规则 "{rule.name}" 更新成功。')
        return redirect('rules:rule_detail', pk=pk)

    return render(request, 'rules/rule_update.html', {'rule': rule})


@login_required
def rule_delete(request, pk):
    """删除规则"""
    rule = get_object_or_404(DetectionRule, id=pk)
    name = rule.name
    rule.delete()

    AuditLog.log(
        action='delete',
        request=request,
        target_type='DetectionRule',
        target_id=pk,
        target_name=name,
        detail=f"删除检测规则: {name}",
    )

    messages.success(request, f'规则 "{name}" 已删除。')
    return redirect('rules:rule_list')


@login_required
def rule_toggle(request, pk):
    """启用/禁用规则"""
    rule = get_object_or_404(DetectionRule, id=pk)
    rule.enabled = not rule.enabled
    rule.save(update_fields=['enabled'])

    action = 'rule_enable' if rule.enabled else 'rule_disable'
    AuditLog.log(
        action=action,
        request=request,
        target_type='DetectionRule',
        target_id=rule.id,
        target_name=rule.name,
        detail=f"{'启用' if rule.enabled else '禁用'}规则: {rule.name}",
    )

    status = '启用' if rule.enabled else '禁用'
    messages.success(request, f'规则 "{rule.name}" 已{status}。')
    return redirect('rules:rule_list')


@login_required
def rule_batch_delete(request):
    """批量删除规则"""
    if request.method == 'POST':
        rule_ids = request.POST.getlist('rule_ids')
        count = DetectionRule.objects.filter(id__in=rule_ids).delete()[0]
        messages.success(request, f'已删除 {count} 条规则。')
    return redirect('rules:rule_list')


@login_required
def api_match_flow(request):
    """对指定流运行规则匹配（API）"""
    flow_id = request.GET.get('flow_id')
    if not flow_id:
        return JsonResponse({'error': '缺少 flow_id'}, status=400)

    from traffic.models import FlowRecord
    try:
        flow = FlowRecord.objects.get(id=flow_id)
    except FlowRecord.DoesNotExist:
        return JsonResponse({'error': '流不存在'}, status=404)

    events = match_all_rules(flow=flow)

    return JsonResponse({
        'matched': len(events) > 0,
        'event_count': len(events),
        'events': [
            {
                'id': e.id,
                'label': e.label,
                'severity': e.severity,
                'source': e.source,
                'created_at': e.created_at.isoformat(),
            }
            for e in events
        ]
    })


@login_required
def api_engine_stats(request):
    """规则引擎性能统计 API（对齐开题报告「性能指标」）"""
    stats = get_match_stats()
    rule_count = DetectionRule.objects.filter(enabled=True).count()
    return JsonResponse({
        'enabled_rules': rule_count,
        'total_matches': stats.get('total_matches', 0),
        'total_flows_scanned': stats.get('total_flows_scanned', 0),
        'last_match_time_ms': round(stats.get('last_match_time_ms', 0), 4),
        'avg_match_time_ms': round(stats.get('avg_match_time_ms', 0), 4),
    })
