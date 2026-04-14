"""
traffic Admin 配置
"""
from django.contrib import admin
from .models import NetworkInterface, PcapFile, TrafficRecord, FlowRecord


@admin.register(NetworkInterface)
class NetworkInterfaceAdmin(admin.ModelAdmin):
    list_display = ('name', 'ip_address', 'is_active', 'created_at')
    list_filter = ('is_active',)


@admin.register(PcapFile)
class PcapFileAdmin(admin.ModelAdmin):
    list_display = ('filename', 'status', 'packet_count', 'file_size', 'uploaded_at')
    list_filter = ('status',)
    date_hierarchy = 'uploaded_at'
    readonly_fields = ('uploaded_at', 'processed_at')


@admin.register(TrafficRecord)
class TrafficRecordAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'src_ip', 'dst_ip', 'dst_port', 'proto', 'length')
    list_filter = ('proto',)
    date_hierarchy = 'timestamp'
    readonly_fields = ('created_at',)


@admin.register(FlowRecord)
class FlowRecordAdmin(admin.ModelAdmin):
    list_display = ('flow_key', 'src_ip', 'dst_ip', 'proto', 'packet_count', 'is_detected', 'label')
    list_filter = ('proto', 'is_detected')
    search_fields = ('src_ip', 'dst_ip', 'flow_key')
    date_hierarchy = 'start_time'
