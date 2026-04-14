"""
rules Admin 配置
"""
from django.contrib import admin
from .models import DetectionRule


@admin.register(DetectionRule)
class DetectionRuleAdmin(admin.ModelAdmin):
    list_display = ('name', 'match_type', 'severity', 'enabled', 'priority', 'match_count', 'updated_at')
    list_filter = ('enabled', 'severity', 'match_type')
    search_fields = ('name', 'description')
    readonly_fields = ('match_count', 'last_match_at', 'created_at', 'updated_at')
    list_editable = ('enabled', 'priority')
