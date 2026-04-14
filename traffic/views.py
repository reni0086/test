"""
流量监测视图
"""
import hashlib
import threading
from datetime import datetime

from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.conf import settings
from django.core.paginator import Paginator
from django.http import JsonResponse, FileResponse
from django.views.decorators.http import require_http_methods
from django.utils import timezone

from .models import NetworkInterface, PcapFile, TrafficRecord, FlowRecord
from .utils import parse_pcap, extract_flow_features
from audit.models import AuditLog


@login_required
def index(request):
    """流量监测首页"""
    total_packets = TrafficRecord.objects.count()
    total_flows = FlowRecord.objects.count()
    recent_pcaps = PcapFile.objects.order_by('-uploaded_at')[:5]
    recent_flows = FlowRecord.objects.order_by('-start_time')[:10]

    context = {
        'total_packets': total_packets,
        'total_flows': total_flows,
        'recent_pcaps': recent_pcaps,
        'recent_flows': recent_flows,
    }
    return render(request, 'traffic/index.html', context)


@login_required
def pcap_list(request):
    """PCAP 文件列表"""
    pcap_list = PcapFile.objects.all().order_by('-uploaded_at')
    paginator = Paginator(pcap_list, 20)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    return render(request, 'traffic/pcap_list.html', {
        'page_obj': page_obj,
        'total': paginator.count,
    })


@login_required
@require_http_methods(['POST'])
def pcap_upload(request):
    """上传 PCAP 文件并异步解析"""
    if 'pcap_file' not in request.FILES:
        messages.error(request, '请选择要上传的 PCAP 文件。')
        return redirect('traffic:pcap_list')

    pcap_file = request.FILES['pcap_file']
    if not pcap_file.name.endswith(('.pcap', '.pcapng', '.cap')):
        messages.error(request, '仅支持 .pcap / .pcapng / .cap 格式。')
        return redirect('traffic:pcap_list')

    # 保存文件
    record = PcapFile.objects.create(
        filename=pcap_file.name,
        file_path=pcap_file,
        file_size=pcap_file.size,
        uploaded_by=request.user,
        status='pending',
    )

    # 异步后台解析（避免超时）
    thread = threading.Thread(target=_process_pcap_async, args=(record.id,))
    thread.daemon = True
    thread.start()

    messages.info(request, f'文件 {pcap_file.name} 已上传，正在后台解析，请稍后刷新页面查看进度。')
    return redirect('traffic:pcap_list')


def _process_pcap_async(pcap_id):
    """后台异步解析 PCAP（在线程中运行）"""
    try:
        record = PcapFile.objects.get(id=pcap_id)
        record.status = 'processing'
        record.save(update_fields=['status'])

        parse_pcap(record)

        record.status = 'completed'
        record.processed_at = timezone.now()
        record.save()
    except Exception as e:
        record = PcapFile.objects.get(id=pcap_id)
        record.status = 'failed'
        record.error_message = str(e)
        record.save(update_fields=['status', 'error_message'])


@login_required
def pcap_detail(request, pk):
    """PCAP 详情"""
    pcap = PcapFile.objects.get(id=pk)
    packets = pcap.packets.order_by('timestamp')[:100]
    flows = pcap.flows.order_by('-start_time')

    return render(request, 'traffic/pcap_detail.html', {
        'pcap': pcap,
        'packets': packets,
        'flows': flows,
    })


@login_required
def pcap_delete(request, pk):
    """删除 PCAP"""
    pcap = PcapFile.objects.get(id=pk)
    pcap.delete()
    messages.success(request, 'PCAP 文件已删除。')
    return redirect('traffic:pcap_list')


@login_required
def flow_list(request):
    """流记录列表"""
    flows = FlowRecord.objects.all().order_by('-start_time')

    # 过滤参数
    proto_filter = request.GET.get('proto', '')
    detected_filter = request.GET.get('detected', '')
    ip_filter = request.GET.get('ip', '').strip()

    if proto_filter:
        flows = flows.filter(proto=proto_filter)
    if detected_filter == '1':
        flows = flows.filter(is_detected=True)
    elif detected_filter == '0':
        flows = flows.filter(is_detected=False)
    if ip_filter:
        flows = flows.filter(src_ip__icontains=ip_filter) | flows.filter(dst_ip__icontains=ip_filter)

    paginator = Paginator(flows, 50)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    return render(request, 'traffic/flow_list.html', {
        'page_obj': page_obj,
        'total': paginator.count,
        'proto_filter': proto_filter,
        'detected_filter': detected_filter,
        'ip_filter': ip_filter,
    })


@login_required
def flow_detail(request, pk):
    """流记录详情"""
    flow = FlowRecord.objects.get(id=pk)
    return render(request, 'traffic/flow_detail.html', {
        'flow': flow,
    })


@login_required
def interface_list(request):
    """网卡列表"""
    try:
        from scapy.all import get_if_list, conf
        ifs = get_if_list()
        ifaces = []
        for name in ifs:
            if name == 'lo':
                continue
            try:
                ip = conf.route.route(name)[2]
            except Exception:
                ip = ''
            ifaces.append({'name': name, 'ip': ip})

        # 同步到数据库
        for iface in ifaces:
            NetworkInterface.objects.update_or_create(
                name=iface['name'],
                defaults={
                    'ip_address': iface['ip'],
                    'is_active': False,
                }
            )
    except ImportError:
        ifaces = []
        messages.warning(request, 'Scapy 未安装，无法枚举网卡。请通过 pip install scapy 安装。')

    db_ifaces = NetworkInterface.objects.all()
    db_iface_names = {i.name for i in db_ifaces}
    return render(request, 'traffic/interface_list.html', {
        'db_ifaces': db_ifaces,
        'live_ifaces': ifaces,
        'db_iface_names': db_iface_names,
    })


@login_required
def api_traffic_stats(request):
    """流量统计 JSON API"""
    from django.db.models import Count, Sum
    from django.db.models.functions import TruncHour

    now = timezone.now()
    since = now - timezone.timedelta(hours=24)

    # 每小时流量趋势
    hourly = (
        TrafficRecord.objects.filter(timestamp__gte=since)
        .annotate(hour=TruncHour('timestamp'))
        .values('hour')
        .annotate(count=Count('id'))
        .order_by('hour')
    )

    # 按协议分布
    by_proto = (
        TrafficRecord.objects.filter(timestamp__gte=since)
        .values('proto')
        .annotate(count=Count('id'))
    )

    # 按源 IP Top10
    top_src = (
        TrafficRecord.objects.filter(timestamp__gte=since)
        .values('src_ip')
        .annotate(count=Count('id'))
        .order_by('-count')[:10]
    )

    return JsonResponse({
        'hourly': list(hourly),
        'by_proto': list(by_proto),
        'top_src': list(top_src),
    })


# Live capture state (module-level singleton)
_live_sessions = {}  # iface_name -> {'sniffer': AsyncSniffer, 'thread': Thread, 'start_time': datetime, 'packet_count': int}


@login_required
def live_capture(request):
    """实时抓包页面"""
    iface_name = request.GET.get('iface', '')
    session = _live_sessions.get(iface_name)
    is_running = session and session.get('sniffer') is not None

    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'start':
            target_iface = request.POST.get('iface', iface_name)
            if not target_iface:
                messages.error(request, '请选择网卡。')
                return redirect('traffic:live_capture')
            if target_iface in _live_sessions and _live_sessions[target_iface].get('sniffer'):
                messages.warning(request, f'{target_iface} 已在抓包中。')
            else:
                _start_live_capture(target_iface, request.user)
                messages.success(request, f'{target_iface} 实时抓包已启动。')
                AuditLog.log(
                    action='capture_start',
                    request=request,
                    target_type='NetworkInterface',
                    target_name=target_iface,
                    detail=f"在网卡 {target_iface} 上启动实时抓包",
                )
        elif action == 'stop':
            target_iface = request.POST.get('iface', iface_name)
            _stop_live_capture(target_iface)
            messages.info(request, f'{target_iface} 已停止抓包。')
            AuditLog.log(
                action='capture_stop',
                request=request,
                target_type='NetworkInterface',
                target_name=target_iface,
                detail=f"在网卡 {target_iface} 上停止实时抓包",
            )
        return redirect('traffic:live_capture')

    # Available interfaces
    try:
        from scapy.all import get_if_list
        live_ifaces = [{'name': n} for n in get_if_list() if n != 'lo']
    except Exception:
        live_ifaces = []

    stats = {}
    for name, sess in _live_sessions.items():
        stats[name] = {
            'running': sess.get('sniffer') is not None,
            'start_time': sess.get('start_time'),
            'packet_count': sess.get('packet_count', 0),
        }

    return render(request, 'traffic/live_capture.html', {
        'live_ifaces': live_ifaces,
        'selected_iface': iface_name,
        'stats': stats,
    })


def _start_live_capture(iface_name, user):
    """启动实时抓包（后台线程）"""
    from scapy.all import AsyncSniffer
    import threading

    def worker():
        try:
            from traffic.utils import _live_packet_handler
            sniffer = AsyncSniffer(iface=iface_name, prn=_live_packet_handler, store=False)
            sniffer.start()
            _live_sessions[iface_name] = {
                'sniffer': sniffer,
                'thread': threading.current_thread(),
                'start_time': timezone.now(),
                'packet_count': 0,
                'user': user,
            }
        except Exception as e:
            pass

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()


def _stop_live_capture(iface_name):
    """停止实时抓包"""
    sess = _live_sessions.get(iface_name)
    if sess and sess.get('sniffer'):
        try:
            sess['sniffer'].stop()
        except Exception:
            pass
        sess['sniffer'] = None


@login_required
def api_live_stats(request):
    """实时抓包状态 JSON API（前端轮询）"""
    stats = {}
    for name, sess in _live_sessions.items():
        sniffer = sess.get('sniffer')
        stats[name] = {
            'running': sniffer is not None,
            'start_time': sess.get('start_time').isoformat() if sess.get('start_time') else None,
            'packet_count': TrafficRecord.objects.filter(
                timestamp__gte=sess.get('start_time') or timezone.now()
            ).exclude(pcap__isnull=False).count() if sess.get('start_time') else 0,
        }
    return JsonResponse({'sessions': stats})
