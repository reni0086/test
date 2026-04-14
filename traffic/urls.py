"""
Traffic URL 配置
"""
from django.urls import path
from . import views

app_name = 'traffic'

urlpatterns = [
    path('', views.index, name='index'),
    path('pcaps/', views.pcap_list, name='pcap_list'),
    path('pcaps/upload/', views.pcap_upload, name='pcap_upload'),
    path('pcaps/<int:pk>/', views.pcap_detail, name='pcap_detail'),
    path('pcaps/<int:pk>/delete/', views.pcap_delete, name='pcap_delete'),
    path('flows/', views.flow_list, name='flow_list'),
    path('flows/<int:pk>/', views.flow_detail, name='flow_detail'),
    path('interfaces/', views.interface_list, name='interface_list'),
    path('api/stats/', views.api_traffic_stats, name='api_stats'),
    path('live/', views.live_capture, name='live_capture'),
    path('api/live-stats/', views.api_live_stats, name='api_live_stats'),
]
