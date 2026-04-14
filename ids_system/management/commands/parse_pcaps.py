"""
Management Command: 批量导入 PCAP 文件进行解析
python manage.py parse_pcaps --dir ./pcaps/
"""
import os
from django.core.management.base import BaseCommand
from django.utils import timezone


class Command(BaseCommand):
    help = '批量解析目录中的所有 PCAP 文件'

    def add_arguments(self, parser):
        parser.add_argument(
            '--dir',
            type=str,
            required=True,
            help='PCAP 文件目录',
        )

    def handle(self, *args, **options):
        pcap_dir = options['dir']

        if not os.path.isdir(pcap_dir):
            self.stdout.write(self.style.ERROR(f'目录不存在: {pcap_dir}'))
            return

        from traffic.models import PcapFile
        from traffic.utils import parse_pcap

        files = [f for f in os.listdir(pcap_dir)
                 if f.endswith(('.pcap', '.pcapng', '.cap'))]

        if not files:
            self.stdout.write(self.style.WARNING('目录中没有 PCAP 文件。'))
            return

        self.stdout.write(f'发现 {len(files)} 个 PCAP 文件，开始解析...')

        for fname in files:
            fpath = os.path.join(pcap_dir, fname)
            try:
                record = PcapFile.objects.create(
                    filename=fname,
                    file_path=fpath,
                    file_size=os.path.getsize(fpath),
                    uploaded_by=None,
                    status='pending',
                )
                self.stdout.write(f'  解析: {fname}...')
                parse_pcap(record)
                record.status = 'completed'
                record.processed_at = timezone.now()
                record.save()
                self.stdout.write(
                    self.style.SUCCESS(f'  OK: {fname} -> {record.packet_count} packets')
                )
            except Exception as e:
                self.stdout.write(
                    self.style.ERROR(f'  FAILED: {fname} -> {str(e)}')
                )

        self.stdout.write(self.style.SUCCESS('全部解析完成。'))
