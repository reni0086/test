"""
检测事件模型
"""
from django.db import models
from django.conf import settings


class DetectionEvent(models.Model):
    """
    检测事件（规则命中或模型推理结果）
    """

    SOURCE_CHOICES = [
        ('rule', '规则匹配'),
        ('dl', '深度学习'),
    ]

    SEVERITY_CHOICES = [
        ('critical', '危急'),
        ('high', '高危'),
        ('medium', '中危'),
        ('low', '低危'),
        ('info', '信息'),
    ]

    source = models.CharField('来源', max_length=10, choices=SOURCE_CHOICES)
    label = models.CharField('攻击类型/标签', max_length=100, db_index=True)
    severity = models.CharField('严重级别', max_length=20, choices=SEVERITY_CHOICES, default='medium')

    # 关联
    rule = models.ForeignKey(
        'rules.DetectionRule', on_delete=models.SET_NULL,
        null=True, blank=True, related_name='events'
    )
    flow = models.ForeignKey(
        'traffic.FlowRecord', on_delete=models.SET_NULL,
        null=True, blank=True, related_name='detection_events'
    )

    # 模型置信度（仅 dl 来源）
    confidence = models.FloatField('置信度', null=True, blank=True)

    # 详情 JSON（如匹配的具体字段、攻击名称等）
    detail_json = models.JSONField('详情(JSON)', default=dict)

    # 是否已处理
    is_handled = models.BooleanField('已处理', default=False, db_index=True)
    handled_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='handled_events'
    )
    handled_at = models.DateTimeField('处理时间', null=True, blank=True)
    handle_note = models.TextField('处理备注', blank=True, default='')

    created_at = models.DateTimeField('发生时间', auto_now_add=True, db_index=True)

    class Meta:
        db_table = 'detection_event'
        verbose_name = '检测事件'
        verbose_name_plural = verbose_name
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['-created_at', 'severity']),
            models.Index(fields=['source', 'is_handled']),
            models.Index(fields=['label']),
        ]

    def __str__(self):
        return f"[{self.get_source_display()}] {self.label} @ {self.created_at}"


class Alert(models.Model):
    """
    预警（从高危事件自动生成或手动创建）
    """

    STATUS_CHOICES = [
        ('new', '新建'),
        ('acknowledged', '已确认'),
        ('investigating', '调查中'),
        ('resolved', '已解决'),
        ('false_positive', '误报'),
    ]

    event = models.OneToOneField(
        DetectionEvent, on_delete=models.CASCADE,
        related_name='alert', null=True, blank=True
    )
    title = models.CharField('预警标题', max_length=300)
    description = models.TextField('预警描述', blank=True, default='')

    severity = models.CharField('严重级别', max_length=20, choices=DetectionEvent.SEVERITY_CHOICES, default='high')
    status = models.CharField('状态', max_length=20, choices=STATUS_CHOICES, default='new')

    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='assigned_alerts'
    )
    resolved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='resolved_alerts'
    )

    created_at = models.DateTimeField('创建时间', auto_now_add=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)
    resolved_at = models.DateTimeField('解决时间', null=True, blank=True)

    class Meta:
        db_table = 'alert'
        verbose_name = '预警'
        verbose_name_plural = verbose_name
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['status', 'severity']),
            models.Index(fields=['-created_at']),
        ]

    def __str__(self):
        return f"[{self.get_status_display()}] {self.title}"
