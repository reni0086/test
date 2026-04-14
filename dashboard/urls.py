"""
dashboard URL 配置
"""
from django.urls import path
from . import views

app_name = 'dashboard'

urlpatterns = [
    path('', views.index, name='index'),
    path('api/kpi/', views.api_kpi, name='api_kpi'),
]
