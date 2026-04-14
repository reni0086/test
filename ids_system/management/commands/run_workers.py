"""
Management Command: 启动后台任务
python manage.py run_workers --interval=60 --batch_size=100

同时执行：
  1. 规则引擎批量扫描（基于 AC 自动机 + 数据库索引优化）
  2. 深度学习模型推理
"""
import time
import threading
import logging
from django.core.management.base import BaseCommand
from django.utils import timezone

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = '启动后台工作器：定期扫描未检测流，运行规则引擎和 DL 推理'

    def add_arguments(self, parser):
        parser.add_argument(
            '--interval', type=int, default=60,
            help='扫描间隔（秒），默认 60 秒',
        )
        parser.add_argument(
            '--batch_size', type=int, default=100,
            help='每批扫描的流数量，默认 100',
        )
        parser.add_argument(
            '--rule_only', action='store_true',
            help='仅运行规则引擎，跳过 DL 推理',
        )

    def handle(self, *args, **options):
        interval = options['interval']
        batch_size = options['batch_size']
        rule_only = options['rule_only']

        self.stdout.write(self.style.SUCCESS(
            f'启动后台工作器 (间隔={interval}s, batch={batch_size}, '
            f'模式={"仅规则引擎" if rule_only else "规则+DL"})'
        ))

        stop_event = threading.Event()

        def worker():
            from rules.engine import scan_flows_batch
            from traffic.models import FlowRecord

            while not stop_event.is_set():
                try:
                    # 1. 规则引擎扫描
                    t0 = time.time()
                    undetected_ids = list(
                        FlowRecord.objects.filter(is_detected=False)
                        .values_list('id', flat=True)[:batch_size]
                    )
                    if undetected_ids:
                        rule_count = scan_flows_batch(undetected_ids)
                        rule_elapsed = (time.time() - t0) * 1000
                        self.stdout.write(
                            f'[{timezone.now():%H:%M:%S}] '
                            f'规则引擎: 扫描 {len(undetected_ids)} 条流, '
                            f'命中 {rule_count} 条事件 ({rule_elapsed:.1f}ms)'
                        )

                    # 2. DL 推理（如果未禁用）
                    if not rule_only:
                        try:
                            import sys, os
                            sys.path.insert(0, os.path.dirname(
                                os.path.dirname(os.path.dirname(
                                    os.path.abspath(__file__)))))
                            from ml.inference import scan_undetected_flows

                            t1 = time.time()
                            dl_count = scan_undetected_flows(batch_size=batch_size)
                            dl_elapsed = time.time() - t1
                            if dl_count > 0:
                                self.stdout.write(
                                    f'[{timezone.now():%H:%M:%S}] '
                                    f'DL 推理: {dl_count} 条事件 ({dl_elapsed:.1f}s)'
                                )
                        except FileNotFoundError:
                            self.stdout.write(
                                f'[{timezone.now():%H:%M:%S}] '
                                f'DL 模型未就绪，跳过推理（请先运行 python ml/train.py）'
                            )
                        except Exception as e:
                            self.stdout.write(
                                self.style.WARNING(f'DL 推理异常: {e}')
                            )
                except Exception as e:
                    self.stdout.write(
                        self.style.ERROR(f'工作器异常: {e}')
                    )
                stop_event.wait(timeout=interval)

        t = threading.Thread(target=worker, daemon=True)
        t.start()

        try:
            while t.is_alive():
                t.join(timeout=1)
        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING('停止工作器...'))
            stop_event.set()
