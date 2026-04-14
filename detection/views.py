"""
detection 应用视图
"""
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.paginator import Paginator
from django.http import JsonResponse
from django.utils import timezone

from .models import DetectionEvent, Alert
from audit.models import AuditLog


@login_required
def event_list(request):
    """检测事件列表"""
    events = DetectionEvent.objects.all().order_by('-created_at')

    # 筛选
    source_filter = request.GET.get('source', '')
    severity_filter = request.GET.get('severity', '')
    handled_filter = request.GET.get('handled', '')
    label_search = request.GET.get('q', '')

    if source_filter:
        events = events.filter(source=source_filter)
    if severity_filter:
        events = events.filter(severity=severity_filter)
    if handled_filter == '1':
        events = events.filter(is_handled=True)
    elif handled_filter == '0':
        events = events.filter(is_handled=False)
    if label_search:
        events = events.filter(label__icontains=label_search)

    paginator = Paginator(events, 30)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    return render(request, 'detection/event_list.html', {
        'page_obj': page_obj,
        'total': paginator.count,
        'source_filter': source_filter,
        'severity_filter': severity_filter,
        'handled_filter': handled_filter,
        'label_search': label_search,
    })


@login_required
def event_detail(request, pk):
    """事件详情"""
    event = get_object_or_404(DetectionEvent, id=pk)
    return render(request, 'detection/event_detail.html', {
        'event': event,
    })


@login_required
def event_handle(request, pk):
    """标记事件已处理"""
    event = get_object_or_404(DetectionEvent, id=pk)
    if request.method == 'POST':
        note = request.POST.get('handle_note', '')
        event.is_handled = True
        event.handled_by = request.user
        event.handled_at = timezone.now()
        event.handle_note = note
        event.save()

        AuditLog.log(
            action='update',
            request=request,
            target_type='DetectionEvent',
            target_id=event.id,
            target_name=event.label,
            detail=f"标记检测事件已处理: {event.label}",
        )

        messages.success(request, '事件已标记为已处理。')
    return redirect('detection:event_list')


@login_required
def alert_list(request):
    """预警列表"""
    alerts = Alert.objects.all().order_by('-created_at')

    status_filter = request.GET.get('status', '')
    severity_filter = request.GET.get('severity', '')

    if status_filter:
        alerts = alerts.filter(status=status_filter)
    if severity_filter:
        alerts = alerts.filter(severity=severity_filter)

    paginator = Paginator(alerts, 30)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    return render(request, 'detection/alert_list.html', {
        'page_obj': page_obj,
        'total': paginator.count,
        'status_filter': status_filter,
        'severity_filter': severity_filter,
    })


@login_required
def alert_update_status(request, pk):
    """更新预警状态"""
    alert = get_object_or_404(Alert, id=pk)
    if request.method == 'POST':
        new_status = request.POST.get('status', alert.status)
        alert.status = new_status
        if new_status in ('resolved', 'false_positive'):
            alert.resolved_by = request.user
            alert.resolved_at = timezone.now()
        elif new_status in ('acknowledged', 'investigating'):
            alert.assignee = request.user
        alert.save()

        AuditLog.log(
            action='alert_ack' if new_status == 'acknowledged' else 'alert_resolve',
            request=request,
            target_type='Alert',
            target_id=alert.id,
            target_name=alert.title,
            detail=f"更新预警状态为: {alert.get_status_display()}",
        )

        messages.success(request, f'预警状态已更新为 "{alert.get_status_display()}"。')
    return redirect('detection:alert_list')


@login_required
def api_detection_summary(request):
    """检测统计 API"""
    from django.db.models import Count

    now = timezone.now()
    since_24h = now - timezone.timedelta(hours=24)
    since_7d = now - timezone.timedelta(days=7)

    rule_count = DetectionEvent.objects.filter(source='rule', created_at__gte=since_24h).count()
    dl_count = DetectionEvent.objects.filter(source='dl', created_at__gte=since_24h).count()
    new_alerts = Alert.objects.filter(status='new').count()
    unresolved = Alert.objects.exclude(status__in=['resolved', 'false_positive']).count()

    # 按时段分布
    by_hour = (
        DetectionEvent.objects.filter(created_at__gte=since_7d)
        .extra(select={'date': "DATE_FORMAT(created_at, '%%Y-%%m-%%d %%H:00:00')"})
        .values('date')
        .annotate(count=Count('id'))
        .order_by('date')
    )

    # 按类型分布
    by_label = (
        DetectionEvent.objects.filter(created_at__gte=since_7d)
        .values('label')
        .annotate(count=Count('id'))
        .order_by('-count')[:10]
    )

    return JsonResponse({
        'rule_count_24h': rule_count,
        'dl_count_24h': dl_count,
        'new_alerts': new_alerts,
        'unresolved_alerts': unresolved,
        'by_hour': list(by_hour),
        'by_label': list(by_label),
    })
