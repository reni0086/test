"""
Traffic 流量监测模型
"""
from django.db import models
from django.conf import settings


class NetworkInterface(models.Model):
    """网卡/网络接口"""

    name = models.CharField('接口名称', max_length=100, unique=True)
    description = models.CharField('描述', max_length=255, blank=True, default='')
    ip_address = models.GenericIPAddressField('IP 地址', null=True, blank=True)
    mac_address = models.CharField('MAC 地址', max_length=17, blank=True, default='')
    is_active = models.BooleanField('启用状态', default=False)
    is_promiscuous = models.BooleanField('混杂模式', default=False)
    created_at = models.DateTimeField('创建时间', auto_now_add=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)

    class Meta:
        db_table = 'network_interface'
        verbose_name = '网卡接口'
        verbose_name_plural = verbose_name
        ordering = ['name']

    def __str__(self):
        return f"{self.name} ({self.ip_address or 'N/A'})"


class PcapFile(models.Model):
    """PCAP 文件上传记录"""

    STATUS_CHOICES = [
        ('pending', '待处理'),
        ('processing', '处理中'),
        ('completed', '已完成'),
        ('failed', '失败'),
    ]

    filename = models.CharField('文件名', max_length=255)
    file_path = models.FileField('文件路径', upload_to='pcaps/%Y/%m/')
    file_size = models.BigIntegerField('文件大小(字节)', default=0)
    packet_count = models.IntegerField('包数量', default=0, blank=True)
    duration = models.FloatField('抓包时长(秒)', default=0.0, blank=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='uploaded_pcaps'
    )
    status = models.CharField('状态', max_length=20, choices=STATUS_CHOICES, default='pending')
    error_message = models.TextField('错误信息', blank=True, default='')
    uploaded_at = models.DateTimeField('上传时间', auto_now_add=True)
    processed_at = models.DateTimeField('处理完成时间', null=True, blank=True)

    class Meta:
        db_table = 'pcap_file'
        verbose_name = 'PCAP 文件'
        verbose_name_plural = verbose_name
        ordering = ['-uploaded_at']

    def __str__(self):
        return self.filename


class TrafficRecord(models.Model):
    """单包流量记录（原始流量）"""

    DIRECTION_CHOICES = [
        ('inbound', '入站'),
        ('outbound', '出站'),
        ('unknown', '未知'),
    ]

    PROTO_CHOICES = [
        ('TCP', 'TCP'),
        ('UDP', 'UDP'),
        ('ICMP', 'ICMP'),
        ('OTHER', '其他'),
    ]

    pcap = models.ForeignKey(
        PcapFile, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='packets'
    )
    timestamp = models.DateTimeField('时间戳', db_index=True)
    src_ip = models.GenericIPAddressField('源 IP')
    dst_ip = models.GenericIPAddressField('目标 IP')
    src_port = models.IntegerField('源端口', default=0)
    dst_port = models.IntegerField('目标端口', default=0)
    proto = models.CharField('协议', max_length=10, choices=PROTO_CHOICES, default='TCP')
    length = models.IntegerField('包长度(字节)', default=0)
    direction = models.CharField('方向', max_length=10, choices=DIRECTION_CHOICES, default='unknown')
    payload_preview = models.BinaryField('载荷预览(截断)', null=True, blank=True)
    payload_hash = models.CharField('载荷哈希', max_length=64, blank=True, default='')
    ttl = models.IntegerField('TTL', default=64, blank=True)
    flags = models.CharField('TCP 标志', max_length=50, blank=True, default='')
    created_at = models.DateTimeField('入库时间', auto_now_add=True)

    class Meta:
        db_table = 'traffic_record'
        verbose_name = '流量记录'
        verbose_name_plural = verbose_name
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['src_ip', 'dst_ip']),
            models.Index(fields=['dst_port']),
            models.Index(fields=['proto']),
            models.Index(fields=['-timestamp', 'proto']),
        ]

    def __str__(self):
        return f"{self.timestamp} {self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.proto}]"


class FlowRecord(models.Model):
    """
    流记录（五元组聚合 + 统计特征）
    与 CIC-IDS2017 / NSL-KDD 特征风格对齐，供深度学习模型使用
    """

    # 五元组键（哈希）
    flow_key = models.CharField('流键', max_length=64, unique=True, db_index=True)

    # 基本信息
    src_ip = models.GenericIPAddressField('源 IP')
    dst_ip = models.GenericIPAddressField('目标 IP')
    src_port = models.IntegerField('源端口')
    dst_port = models.IntegerField('目标端口')
    proto = models.CharField('协议', max_length=10)

    # 时间
    start_time = models.DateTimeField('流开始时间', db_index=True)
    end_time = models.DateTimeField('流结束时间', null=True, blank=True)
    duration = models.FloatField('持续时间(秒)', default=0.0)

    # 包/字节计数
    fwd_pkt_count = models.IntegerField('前向包数', default=0)
    bwd_pkt_count = models.IntegerField('后向包数', default=0)
    fwd_byte_count = models.IntegerField('前向字节', default=0)
    bwd_byte_count = models.IntegerField('后向字节', default=0)

    # 包长统计
    fwd_pkt_len_mean = models.FloatField('前向包长均值', default=0.0)
    fwd_pkt_len_std = models.FloatField('前向包长标准差', default=0.0)
    bwd_pkt_len_mean = models.FloatField('后向包长均值', default=0.0)
    bwd_pkt_len_std = models.FloatField('后向包长标准差', default=0.0)
    pkt_len_min = models.IntegerField('最小包长', default=0)
    pkt_len_max = models.IntegerField('最大包长', default=0)
    pkt_len_total = models.IntegerField('总包长', default=0)

    # 速率与间隔
    flow_byps = models.FloatField('流字节速率(B/s)', default=0.0)   # bytes per second
    flow_pps = models.FloatField('流包速率(p/s)', default=0.0)
    fwd_iat_mean = models.FloatField('前向包间隔均值', default=0.0)
    fwd_iat_std = models.FloatField('前向包间隔标准差', default=0.0)
    fwd_iat_max = models.FloatField('前向包间隔最大值', default=0.0)
    bwd_iat_mean = models.FloatField('后向包间隔均值', default=0.0)
    bwd_iat_std = models.FloatField('后向包间隔标准差', default=0.0)

    # TCP 标志计数
    tcp_syn_count = models.IntegerField('SYN 计数', default=0)
    tcp_ack_count = models.IntegerField('ACK 计数', default=0)
    tcp_fin_count = models.IntegerField('FIN 计数', default=0)
    tcp_rst_count = models.IntegerField('RST 计数', default=0)
    tcp_psh_count = models.IntegerField('PSH 计数', default=0)

    # 额外特征（对齐 CIC 风格）
    down_up_ratio = models.FloatField('下行/上行比率', default=0.0)
    avg_fwd_segment_size = models.FloatField('平均前向段大小', default=0.0)
    avg_bwd_segment_size = models.FloatField('平均后向段大小', default=0.0)
    fwd_header_len = models.IntegerField('前向头部长度', default=0)
    bwd_header_len = models.IntegerField('后向头部长度', default=0)

    # 元数据
    packet_count = models.IntegerField('总包数', default=0)
    total_byte_count = models.IntegerField('总字节数', default=0)
    label = models.CharField('标签', max_length=50, blank=True, default='')
    pcap = models.ForeignKey(
        PcapFile, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='flows'
    )
    is_detected = models.BooleanField('已检测', default=False, db_index=True)
    created_at = models.DateTimeField('入库时间', auto_now_add=True)

    class Meta:
        db_table = 'flow_record'
        verbose_name = '流记录'
        verbose_name_plural = verbose_name
        ordering = ['-start_time']
        indexes = [
            models.Index(fields=['-start_time']),
            models.Index(fields=['src_ip', 'dst_ip']),
            models.Index(fields=['label']),
            models.Index(fields=['is_detected']),
        ]

    def __str__(self):
        return f"{self.flow_key[:16]}... {self.packet_count}pkts {self.total_byte_count}bytes"

    def to_feature_vector(self):
        """转换为模型输入向量"""
        return [
            self.duration,
            self.fwd_pkt_count, self.bwd_pkt_count,
            self.fwd_byte_count, self.bwd_byte_count,
            self.packet_count, self.total_byte_count,
            self.fwd_pkt_len_mean, self.fwd_pkt_len_std,
            self.bwd_pkt_len_mean, self.bwd_pkt_len_std,
            self.pkt_len_min, self.pkt_len_max,
            self.fwd_iat_mean, self.fwd_iat_std, self.fwd_iat_max,
            self.bwd_iat_mean, self.bwd_iat_std,
            self.tcp_syn_count, self.tcp_ack_count, self.tcp_fin_count,
            self.tcp_rst_count, self.tcp_psh_count,
            self.down_up_ratio,
            self.avg_fwd_segment_size, self.avg_bwd_segment_size,
            self.fwd_header_len, self.bwd_header_len,
            self.flow_byps, self.flow_pps,
        ]
