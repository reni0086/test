"""
账户视图 - 登录/注册/个人资料
"""
from django.shortcuts import render, redirect
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView, LogoutView
from django.contrib import messages
from django.urls import reverse_lazy
from django.views.generic import CreateView, UpdateView, ListView
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django import forms
from django.contrib.auth.models import User

from .models import UserProfile


class CustomLoginView(LoginView):
    """自定义登录视图"""

    template_name = 'accounts/login.html'
    redirect_authenticated_user = True

    def form_valid(self, form):
        user = form.get_user()
        login(self.request, user)
        messages.success(self.request, f'欢迎回来，{user.username}！')
        return super().form_valid(form)

    def form_invalid(self, form):
        messages.error(self.request, '用户名或密码错误，请重试。')
        return super().form_invalid(form)


class CustomLogoutView(LogoutView):
    """退出登录"""

    next_page = reverse_lazy('login')

    def dispatch(self, request, *args, **kwargs):
        messages.info(request, '您已成功退出登录。')
        return super().dispatch(request, *args, **kwargs)


class UserRegisterForm(forms.ModelForm):
    """用户注册表单"""

    password1 = forms.CharField(label='密码', widget=forms.PasswordInput, min_length=6)
    password2 = forms.CharField(label='确认密码', widget=forms.PasswordInput)
    role = forms.ChoiceField(label='角色', choices=UserProfile.ROLE_CHOICES[1:])

    class Meta:
        model = User
        fields = ('username', 'email', 'first_name')

    def clean_password2(self):
        cd = self.cleaned_data
        if cd['password1'] != cd['password2']:
            raise forms.ValidationError('两次输入的密码不一致。')
        return cd['password2']

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_password(self.cleaned_data['password1'])
        if commit:
            user.save()
            UserProfile.objects.create(
                user=user,
                role=self.cleaned_data['role']
            )
        return user


class RegisterView(CreateView):
    """用户注册"""

    model = User
    form_class = UserRegisterForm
    template_name = 'accounts/register.html'
    success_url = reverse_lazy('login')

    def form_valid(self, form):
        messages.success(self.request, '注册成功！请登录。')
        return super().form_valid(form)


class ProfileUpdateView(LoginRequiredMixin, UpdateView):
    """个人资料更新"""

    model = User
    fields = ('first_name', 'email')
    template_name = 'accounts/profile.html'
    success_url = reverse_lazy('profile')

    def get_object(self):
        return self.request.user

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['profile'] = self.request.user.profile
        return ctx

    def form_valid(self, form):
        messages.success(self.request, '资料更新成功。')
        return super().form_valid(form)


@login_required
def profile_view(request):
    """个人资料页面"""
    return render(request, 'accounts/profile.html', {
        'user': request.user,
        'profile': request.user.profile,
    })
