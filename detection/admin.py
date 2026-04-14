"""
detection Admin 配置
"""
from django.contrib import admin
from .models import DetectionEvent, Alert


@admin.register(DetectionEvent)
class DetectionEventAdmin(admin.ModelAdmin):
    list_display = ('id', 'source', 'label', 'severity', 'confidence', 'is_handled', 'created_at')
    list_filter = ('source', 'severity', 'is_handled')
    search_fields = ('label',)
    date_hierarchy = 'created_at'
    readonly_fields = ('created_at',)


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ('id', 'title', 'severity', 'status', 'created_at')
    list_filter = ('status', 'severity')
    search_fields = ('title',)
    date_hierarchy = 'created_at'
