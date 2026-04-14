"""
PCAP 解析与流特征提取工具
"""
import hashlib
import struct
import statistics
from datetime import datetime, timedelta, timezone as dt_tz

from django.db import transaction
from django.utils import timezone

from .models import TrafficRecord, FlowRecord, PcapFile


def make_flow_key(src_ip, dst_ip, src_port, dst_port, proto, pcap_id=None):
    """生成流唯一键。若传入 pcap_id，则键仅在同一 PCAP 内唯一，避免多文件五元组重复导致全局唯一冲突。"""
    # 确保顺序固定（五元组排序）
    if (src_ip, src_port) > (dst_ip, dst_port):
        src_ip, dst_ip = dst_ip, src_ip
        src_port, dst_port = dst_port, src_port
    key_str = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}/{proto}"
    if pcap_id is not None:
        key_str = f"pcap:{pcap_id}|{key_str}"
    return hashlib.md5(key_str.encode()).hexdigest()


def parse_pcap(pcap_record):
    """
    使用 Scapy 解析 PCAP 文件，按五元组聚合为 FlowRecord
    同步写入 TrafficRecord(包级) 和 FlowRecord(流级)
    """
    try:
        from scapy.all import rdpcap, TCP, UDP, IP
    except ImportError:
        raise ImportError("需要安装 scapy: pip install scapy")

    file_path = pcap_record.file_path.path
    packets = rdpcap(file_path)

    pcap_record.packet_count = len(packets)
    pcap_record.save(update_fields=['packet_count'])

    # 流缓冲区: flow_key -> list of (timestamp, length, direction, flags)
    flow_data = {}   # flow_key -> {packets: [], stats: {}}

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue

        ts = datetime.fromtimestamp(float(pkt.time), tz=dt_tz.utc)
        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        length = ip_layer.len

        proto = 'OTHER'
        src_port, dst_port = 0, 0
        flags = ''

        if pkt.haslayer(TCP):
            proto = 'TCP'
            tcp_layer = pkt[TCP]
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            flags = str(tcp_layer.flags)
        elif pkt.haslayer(UDP):
            proto = 'UDP'
            udp_layer = pkt[UDP]
            src_port = udp_layer.sport
            dst_port = udp_layer.dport

        fkey = make_flow_key(
            src_ip, dst_ip, src_port, dst_port, proto,
            pcap_id=pcap_record.pk,
        )

        if fkey not in flow_data:
            flow_data[fkey] = {
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'proto': proto,
                'start_time': ts,
                'end_time': ts,
                'fwd_pkts': [],   # (ts, length)
                'bwd_pkts': [],   # (ts, length)
                'tcp_flags': [],
                'total_bytes': 0,
                'total_packets': 0,
            }

        fd = flow_data[fkey]
        fd['end_time'] = ts
        fd['total_bytes'] += length
        fd['total_packets'] += 1

        # 简化方向判断（按源 IP 顺序）
        if (src_ip, src_port) <= (dst_ip, dst_port):
            fd['fwd_pkts'].append((ts, length))
        else:
            fd['bwd_pkts'].append((ts, length))

        if flags:
            fd['tcp_flags'].append(flags)

    # 写入 TrafficRecord 和 FlowRecord
    with transaction.atomic():
        for fkey, fd in flow_data.items():
            duration = (fd['end_time'] - fd['start_time']).total_seconds()
            if duration <= 0:
                duration = 0.001

            # 统计特征
            fwd_lens = [l for _, l in fd['fwd_pkts']]
            bwd_lens = [l for _, l in fd['bwd_pkts']]
            fwd_iat = [(fd['fwd_pkts'][i+1][0] - fd['fwd_pkts'][i][0]).total_seconds()
                       for i in range(len(fd['fwd_pkts']) - 1)]
            bwd_iat = [(fd['bwd_pkts'][i+1][0] - fd['bwd_pkts'][i][0]).total_seconds()
                       for i in range(len(fd['bwd_pkts']) - 1)]

            fwd_bytes = sum(fwd_lens)
            bwd_bytes = sum(bwd_lens)
            total_bytes = fwd_bytes + bwd_bytes

            # TCP 标志统计
            syn_count = sum(1 for f in fd['tcp_flags'] if 'S' in f)
            ack_count = sum(1 for f in fd['tcp_flags'] if 'A' in f)
            fin_count = sum(1 for f in fd['tcp_flags'] if 'F' in f)
            rst_count = sum(1 for f in fd['tcp_flags'] if 'R' in f)
            psh_count = sum(1 for f in fd['tcp_flags'] if 'P' in f)

            flow = FlowRecord.objects.create(
                flow_key=fkey,
                src_ip=fd['src_ip'],
                dst_ip=fd['dst_ip'],
                src_port=fd['src_port'],
                dst_port=fd['dst_port'],
                proto=fd['proto'],
                start_time=fd['start_time'],
                end_time=fd['end_time'],
                duration=duration,
                fwd_pkt_count=len(fd['fwd_pkts']),
                bwd_pkt_count=len(fd['bwd_pkts']),
                fwd_byte_count=fwd_bytes,
                bwd_byte_count=bwd_bytes,
                fwd_pkt_len_mean=statistics.mean(fwd_lens) if fwd_lens else 0.0,
                fwd_pkt_len_std=statistics.stdev(fwd_lens) if len(fwd_lens) > 1 else 0.0,
                bwd_pkt_len_mean=statistics.mean(bwd_lens) if bwd_lens else 0.0,
                bwd_pkt_len_std=statistics.stdev(bwd_lens) if len(bwd_lens) > 1 else 0.0,
                pkt_len_min=min(fwd_lens + bwd_lens) if (fwd_lens + bwd_lens) else 0,
                pkt_len_max=max(fwd_lens + bwd_lens) if (fwd_lens + bwd_lens) else 0,
                pkt_len_total=total_bytes,
                flow_byps=total_bytes / duration if duration > 0 else 0.0,
                flow_pps=fd['total_packets'] / duration if duration > 0 else 0.0,
                fwd_iat_mean=statistics.mean(fwd_iat) if fwd_iat else 0.0,
                fwd_iat_std=statistics.stdev(fwd_iat) if len(fwd_iat) > 1 else 0.0,
                fwd_iat_max=max(fwd_iat) if fwd_iat else 0.0,
                bwd_iat_mean=statistics.mean(bwd_iat) if bwd_iat else 0.0,
                bwd_iat_std=statistics.stdev(bwd_iat) if len(bwd_iat) > 1 else 0.0,
                tcp_syn_count=syn_count,
                tcp_ack_count=ack_count,
                tcp_fin_count=fin_count,
                tcp_rst_count=rst_count,
                tcp_psh_count=psh_count,
                down_up_ratio=bwd_bytes / fwd_bytes if fwd_bytes > 0 else 0.0,
                avg_fwd_segment_size=fwd_bytes / len(fwd_lens) if fwd_lens else 0.0,
                avg_bwd_segment_size=bwd_bytes / len(bwd_lens) if bwd_lens else 0.0,
                fwd_header_len=20 * len(fd['fwd_pkts']),
                bwd_header_len=20 * len(fd['bwd_pkts']),
                packet_count=fd['total_packets'],
                total_byte_count=total_bytes,
                pcap=pcap_record,
            )

    pcap_record.duration = duration if duration > 0 else 0.0
    pcap_record.save(update_fields=['duration'])

    return flow_data


def extract_flow_features(flow_record):
    """从 FlowRecord 提取模型输入特征向量"""
    return flow_record.to_feature_vector()


def _live_packet_handler(pkt):
    """实时抓包包处理器（写入 TrafficRecord）"""
    try:
        from scapy.all import IP, TCP, UDP, ICMP
        if not pkt.haslayer(IP):
            return

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        proto_map = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}
        proto = proto_map.get(pkt[IP].proto, 'OTHER')
        src_port = 0
        dst_port = 0
        direction = 'unknown'

        if pkt.haslayer(TCP):
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

        try:
            from django.utils import timezone as dz
            ts = dz.now()
        except Exception:
            from datetime import datetime
            ts = datetime.now()

        try:
            TrafficRecord.objects.create(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                length=pkt[IP].len,
                direction=direction,
                ttl=pkt[IP].ttl if hasattr(pkt[IP], 'ttl') else 64,
            )
        except Exception:
            pass
    except Exception:
        pass
