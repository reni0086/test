"""
对抗训练模块
实现 FGSM / PGD 扰动，对应论文「噪声干扰」段落
"""
import torch
import torch.nn as nn
from torch.autograd import grad


class FGSMAttack:
    """Fast Gradient Sign Method (FGSM) — 单步对抗攻击"""

    def __init__(self, model, epsilon=0.01, targeted=False):
        self.model = model
        self.epsilon = epsilon
        self.targeted = targeted

    def perturb(self, x, y, criterion):
        """对输入 x 添加 FGSM 扰动"""
        x.requires_grad = True
        outputs = self.model(x)
        loss = criterion(outputs, y)

        if x.grad is not None:
            x.grad.zero_()
        loss.backward()

        with torch.no_grad():
            if self.targeted:
                perturbation = -self.epsilon * x.grad.sign()
            else:
                perturbation = self.epsilon * x.grad.sign()

        adv_x = x + perturbation
        adv_x = torch.clamp(adv_x, x.min(), x.max())  # 保持数据范围
        return adv_x


class PGDAttack:
    """Projected Gradient Descent (PGD) — 迭代对抗攻击，抗干扰性更强"""

    def __init__(self, model, epsilon=0.01, alpha=0.002, num_steps=7, targeted=False):
        self.model = model
        self.epsilon = epsilon
        self.alpha = alpha
        self.num_steps = num_steps
        self.targeted = targeted

    def perturb(self, x, y, criterion):
        """对输入 x 添加 PGD 扰动"""
        x_orig = x.detach().clone()
        x_adv = x.detach().clone()

        for _ in range(self.num_steps):
            x_adv.requires_grad = True
            outputs = self.model(x_adv)
            loss = criterion(outputs, y)

            if x_adv.grad is not None:
                x_adv.grad.zero_()
            loss.backward()

            with torch.no_grad():
                if self.targeted:
                    x_adv += self.alpha * x_adv.grad.sign()
                else:
                    x_adv -= self.alpha * x_adv.grad.sign()

            # 投影回 epsilon 球
            perturbation = x_adv - x_orig
            perturbation = torch.clamp(perturbation, -self.epsilon, self.epsilon)
            x_adv = (x_orig + perturbation).detach().clone()

            # 保持数据范围
            x_adv = torch.clamp(x_adv, x_orig.min(), x_orig.max())

        return x_adv


def adversarial_training(model, x, y, criterion,
                         attack_class=FGSMAttack,
                         lambda_adv=0.5,
                         attack_kwargs=None):
    """
    对抗训练主函数

    损失 = loss_clean + lambda_adv * loss_adv

    Args:
        model: 待训练模型
        x, y: 干净样本和标签
        criterion: 损失函数
        attack_class: 攻击类（FGSMAttack 或 PGDAttack）
        lambda_adv: 对抗损失权重（论文建议 0.3~0.7）
        attack_kwargs: 攻击器参数字典
    """
    if attack_kwargs is None:
        attack_kwargs = {}

    # 干净样本损失
    logits_clean = model(x)
    loss_clean = criterion(logits_clean, y)

    # 对抗样本
    attacker = attack_class(model, **attack_kwargs)
    x_adv = attacker.perturb(x.detach().clone(), y, criterion)

    logits_adv = model(x_adv)
    loss_adv = criterion(logits_adv, y)

    total_loss = loss_clean + lambda_adv * loss_adv
    return total_loss, loss_clean, loss_adv
