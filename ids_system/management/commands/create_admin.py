"""
Management Command: 创建默认管理员账号
python manage.py create_admin
"""
from django.core.management.base import BaseCommand
from django.contrib.auth.models import User


class Command(BaseCommand):
    help = '创建默认管理员账号 admin / admin123'

    def handle(self, *args, **options):
        username = 'admin'
        password = 'admin123'
        email = 'admin@ids.local'

        if User.objects.filter(username=username).exists():
            user = User.objects.get(username=username)
            user.set_password(password)
            user.save()
            self.stdout.write(
                self.style.WARNING(f'管理员 {username} 已存在，密码已重置。')
            )
        else:
            user = User.objects.create_superuser(
                username=username,
                email=email,
                password=password,
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f'管理员 {username} 创建成功 (密码: {password})'
                )
            )
