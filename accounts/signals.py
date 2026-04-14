"""
Django signals: 自动创建 UserProfile 并记录登录日志
"""
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.contrib.auth.models import User

from .models import UserProfile


@receiver(post_save, sender=User)
def create_user_profile(sender, instance, created, **kwargs):
    """新用户创建时自动创建 UserProfile"""
    if created:
        UserProfile.objects.get_or_create(user=instance)
