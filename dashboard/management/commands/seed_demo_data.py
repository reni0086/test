"""
写入演示用规则与示例流量/事件，便于首页图表与 KPI 有数据展示。
"""
import hashlib
import random

from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from django.utils import timezone
from datetime import timedelta

from rules.models import DetectionRule
from traffic.models import FlowRecord
from detection.models import DetectionEvent


def _flow_key(src_ip, dst_ip, sp, dp, proto):
    raw = f"{src_ip}:{sp}->{dst_ip}:{dp}:{proto}"
    return hashlib.sha256(raw.encode()).hexdigest()[:64]


class Command(BaseCommand):
    help = '创建演示规则与示例流/检测事件（可重复执行，流按唯一键跳过）'

    def handle(self, *args, **options):
        user = User.objects.filter(is_superuser=True).first() or User.objects.first()

        rules_data = [
            ('可疑 Telnet 端口', 'port', {'dst_port': 23}, 'high', 10),
            ('HTTP 明文流量', 'port', {'dst_port': 80}, 'low', 50),
            ('DNS 查询 (UDP)', 'combined', {'proto': 'UDP', 'dst_port': 53}, 'info', 80),
        ]
        for name, mtype, pattern, sev, prio in rules_data:
            obj, created = DetectionRule.objects.get_or_create(
                name=name,
                defaults={
                    'match_type': mtype,
                    'pattern_json': pattern,
                    'severity': sev,
                    'priority': prio,
                    'enabled': True,
                    'description': '演示数据',
                    'created_by': user,
                },
            )
            if created:
                self.stdout.write(self.style.SUCCESS(f'已创建规则: {name}'))

        now = timezone.now()
        samples = [
            ('192.168.1.100', '10.0.0.5', 49152, 80, 'TCP'),
            ('203.0.113.7', '192.168.1.1', 44321, 23, 'TCP'),
            ('10.0.0.12', '8.8.8.8', 5555, 53, 'UDP'),
            ('172.16.0.50', '10.0.0.5', 3389, 443, 'TCP'),
            ('198.51.100.2', '192.168.1.100', 12345, 8080, 'TCP'),
        ]
        flow_objs = []
        for i, (sip, dip, sp, dp, proto) in enumerate(samples):
            fk = _flow_key(sip, dip, sp, dp, proto)
            if FlowRecord.objects.filter(flow_key=fk).exists():
                continue
            start = now - timedelta(hours=random.randint(0, 20), minutes=random.randint(0, 59))
            fr = FlowRecord(
                flow_key=fk,
                src_ip=sip,
                dst_ip=dip,
                src_port=sp,
                dst_port=dp,
                proto=proto,
                start_time=start,
                end_time=start + timedelta(seconds=30),
                duration=30.0,
                fwd_pkt_count=10 + i,
                bwd_pkt_count=8 + i,
                fwd_byte_count=500 + i * 100,
                bwd_byte_count=400,
                packet_count=20 + i * 2,
                total_byte_count=900 + i * 100,
                label='PortScan' if i % 2 == 0 else 'Normal',
            )
            fr.save()
            flow_objs.append(fr)
            self.stdout.write(self.style.SUCCESS(f'已创建示例流: {sip} -> {dip}'))

        r1 = DetectionRule.objects.filter(name='可疑 Telnet 端口').first()
        if r1 and flow_objs:
            f = flow_objs[0]
            if not DetectionEvent.objects.filter(flow=f, source='rule').exists():
                DetectionEvent.objects.create(
                    source='rule',
                    label=r1.name,
                    severity='high',
                    rule=r1,
                    flow=f,
                    detail_json={'demo': True},
                )
                self.stdout.write(self.style.SUCCESS('已创建规则类检测事件示例'))

        if flow_objs:
            f2 = flow_objs[-1]
            if not DetectionEvent.objects.filter(flow=f2, source='dl').exists():
                DetectionEvent.objects.create(
                    source='dl',
                    label='DDoS',
                    severity='medium',
                    flow=f2,
                    confidence=0.82,
                    detail_json={'model': 'demo', 'confidence': 82},
                )
                self.stdout.write(self.style.SUCCESS('已创建深度学习类检测事件示例'))

        self.stdout.write(self.style.WARNING('完成。请刷新首页查看图表与 KPI。'))
