"""
dashboard 应用视图 - 首页统计与图表数据 API
"""
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.db.models import Count, Sum, Avg
from django.utils import timezone
from datetime import timedelta

from traffic.models import FlowRecord, TrafficRecord, PcapFile
from detection.models import DetectionEvent, Alert
from rules.models import DetectionRule


@login_required
def index(request):
    """首页视图"""
    now = timezone.now()
    since_24h = now - timedelta(hours=24)
    since_7d = now - timedelta(days=7)

    # KPI 指标
    total_flows = FlowRecord.objects.count()
    total_packets = TrafficRecord.objects.count()
    rule_count = DetectionRule.objects.filter(enabled=True).count()

    events_24h = DetectionEvent.objects.filter(created_at__gte=since_24h).count()
    rule_events = DetectionEvent.objects.filter(source='rule', created_at__gte=since_24h).count()
    dl_events = DetectionEvent.objects.filter(source='dl', created_at__gte=since_24h).count()

    new_alerts = Alert.objects.filter(status='new').count()
    unresolved_alerts = Alert.objects.exclude(status__in=['resolved', 'false_positive']).count()

    # 最近预警
    recent_alerts = Alert.objects.exclude(
        status__in=['resolved', 'false_positive']
    ).order_by('-created_at')[:8]

    # 最近事件
    recent_events = DetectionEvent.objects.order_by('-created_at')[:10]

    # 处理中的 PCAP
    processing_pcaps = PcapFile.objects.filter(status='processing').count()

    context = {
        'total_flows': total_flows,
        'total_packets': total_packets,
        'rule_count': rule_count,
        'events_24h': events_24h,
        'rule_events_24h': rule_events,
        'dl_events_24h': dl_events,
        'new_alerts': new_alerts,
        'unresolved_alerts': unresolved_alerts,
        'recent_alerts': recent_alerts,
        'recent_events': recent_events,
        'processing_pcaps': processing_pcaps,
    }
    return render(request, 'dashboard/index.html', context)


@login_required
def api_kpi(request):
    """
    首页 KPI 数据 API
    返回 JSON 供前端 Chart.js / ECharts 渲染图表
    """
    now = timezone.now()
    since_24h = now - timedelta(hours=24)
    since_7d = now - timedelta(days=7)

    # 过去 24 小时每小时统计数据
    hourly_data = []
    for i in range(24, -1, -1):
        t = now - timedelta(hours=i)
        start = t.replace(minute=0, second=0, microsecond=0)
        end = start + timedelta(hours=1)

        flow_count = FlowRecord.objects.filter(start_time__gte=start, start_time__lt=end).count()
        flow_bytes = FlowRecord.objects.filter(start_time__gte=start, start_time__lt=end) \
            .aggregate(total=Sum('total_byte_count'))['total'] or 0
        event_count = DetectionEvent.objects.filter(created_at__gte=start, created_at__lt=end).count()
        rule_count_h = DetectionEvent.objects.filter(
            source='rule', created_at__gte=start, created_at__lt=end
        ).count()
        dl_count_h = DetectionEvent.objects.filter(
            source='dl', created_at__gte=start, created_at__lt=end
        ).count()
        alert_count = Alert.objects.filter(created_at__gte=start, created_at__lt=end).count()

        hourly_data.append({
            'hour': start.strftime('%H:00'),
            'flows': flow_count,
            'bytes': int(flow_bytes),
            'events': event_count,
            'rule_events': rule_count_h,
            'dl_events': dl_count_h,
            'alerts': alert_count,
        })

    # 事件类型分布（饼图）
    event_dist = (
        DetectionEvent.objects.filter(created_at__gte=since_7d)
        .values('label')
        .annotate(count=Count('id'))
        .order_by('-count')[:12]
    )

    # 来源对比
    source_dist = (
        DetectionEvent.objects.filter(created_at__gte=since_24h)
        .values('source')
        .annotate(count=Count('id'))
    )

    # 严重级别分布
    severity_dist = (
        DetectionEvent.objects.filter(created_at__gte=since_24h)
        .values('severity')
        .annotate(count=Count('id'))
    )

    # 协议分布
    proto_dist = (
        FlowRecord.objects.filter(start_time__gte=since_24h)
        .values('proto')
        .annotate(count=Count('id'))
    )

    # Top 攻击源 IP（排除空标签；Django 不支持 label__ne 查找）
    top_src = (
        FlowRecord.objects.filter(start_time__gte=since_24h)
        .exclude(label='')
        .values('src_ip')
        .annotate(count=Count('id'))
        .order_by('-count')[:8]
    )

    return JsonResponse({
        'hourly': hourly_data,
        'event_dist': list(event_dist),
        'source_dist': list(source_dist),
        'severity_dist': list(severity_dist),
        'proto_dist': list(proto_dist),
        'top_src': list(top_src),
    })
