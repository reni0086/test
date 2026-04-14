# 网络入侵检测系统

基于 **Django + MySQL + HTML** 的 Web 入侵检测系统，融合 **CNN-LSTM 双级注意力深度学习模型** 对网络流量进行实时/离线检测。

---

## 系统架构

```
┌─────────────────────────────────────────────────────────────┐
│                        Web 层 (Django + HTML)                │
│  登录/注册 │ 首页仪表盘 │ 流量监测 │ 管理控制 │ 检测结果 │ 日志  │
└──────────────────────┬──────────────────────────────────────┘
                       │ JSON API
┌──────────────────────▼──────────────────────────────────────┐
│               Django ORM + MySQL 数据库                       │
│  DetectionRule │ FlowRecord │ TrafficRecord │ DetectionEvent │
└──────────────────────┬──────────────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────────────┐
│                      检测层                                  │
│   ┌──────────────┐          ┌────────────────────────────┐  │
│   │  规则引擎     │          │  CNN-LSTM 双级注意力模型   │  │
│   │  JSON 模式匹配│          │  (PyTorch / inference.py) │  │
│   └──────────────┘          └────────────────────────────┘  │
└──────────────────────┬──────────────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────────────┐
│                      采集层                                  │
│   PCAP 文件上传解析（Scapy） │ 实时网卡抓包（可选）           │
└─────────────────────────────────────────────────────────────┘
```

## 功能模块

| 模块 | 说明 |
|------|------|
| 用户管理 | 登录/注册/角色（管理员/操作员/分析师/访客） |
| 首页仪表盘 | KPI 卡片、事件趋势图、来源对比、攻击分布 |
| 流量监测 | PCAP 上传解析、流记录列表、网卡枚举 |
| 管理控制 | 检测规则 CRUD、启用/禁用、快速模板 |
| 检测结果 | 规则命中列表、DL 模型检测、筛选与处理 |
| 预警中心 | 高危事件自动预警、状态流转（确认→调查→解决） |
| 操作日志 | 审计所有用户操作（规则变更、登录登出等） |
| 深度学习 | CNN-LSTM+双级注意力训练与推理服务 |

## 技术栈

- **后端框架**：Django 3.2 LTS + Python 3.8+
- **数据库**：MySQL 8（主数据存储）
- **前端**：HTML5 + Bootstrap 5 + Chart.js
- **流量处理**：Scapy（PCAP 解析与流聚合）
- **深度学习**：PyTorch（CNN-LSTM 双级注意力网络）
- **环境**：Windows + PyCharm + Navicat（可演示）

## 快速部署

### 1. 环境准备

```bash
# 克隆或下载本项目到本地
cd "C:\Users\Ren\Desktop\系统"

# 创建虚拟环境（推荐）
python -m venv venv
.\venv\Scripts\activate

# 安装依赖
pip install -r requirements.txt
```

### 2. MySQL 数据库配置

```bash
# 登录 MySQL 创建数据库
mysql -u root -p
```

```sql
CREATE DATABASE ids_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'ids_user'@'localhost' IDENTIFIED BY 'ids_password';
GRANT ALL PRIVILEGES ON ids_db.* TO 'ids_user'@'localhost';
FLUSH PRIVILEGES;
```

编辑项目根目录的 `.env` 文件（或创建 `C:\Users\Ren\Desktop\系统\.env`）：

```env
DJANGO_SECRET_KEY=your-secret-key-change-this
DJANGO_DEBUG=True
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1
MYSQL_HOST=localhost
MYSQL_PORT=3306
MYSQL_NAME=ids_db
MYSQL_USER=ids_user
MYSQL_PASSWORD=ids_password
```

### 3. 数据库迁移

```bash
python manage.py makemigrations
python manage.py migrate

# 创建默认管理员（账号: admin / 密码: admin123）
python manage.py create_admin
```

### 4. 运行开发服务器

```bash
python manage.py runserver
```

打开浏览器访问 **http://localhost:8000/accounts/login/**

---

## 深度学习模型训练

### 训练模型（可选，需要 GPU 加速更佳）

```bash
# 进入 ml 目录
cd ml

# 使用模拟数据快速验证（无需下载 CIC-IDS2017）
python train.py --epochs 10 --device cpu

# 使用真实 CIC-IDS2017 数据（将数据放入 ./data/CIC-IDS2017/）
python train.py --data_dir ./data --epochs 50 --device cuda --use_adversarial
```

### 训练产物

- `ml/best_model.pt` — 最佳验证集权重
- `ml/feature_config.json` — 特征配置（均值、标准差）
- `ml/training_log.csv` — 训练日志

### 启动后台推理服务

```bash
# 持续扫描未检测流，每 60 秒一次
python manage.py run_workers --interval=60 --batch_size=100
```

---

## 目录结构

```
系统/
├── ids_system/              # Django 项目配置
│   ├── settings.py          # 主配置文件
│   ├── urls.py              # 总路由
│   └── management/commands/ # Django 管理命令
│       ├── create_admin.py  # 创建管理员
│       ├── run_workers.py   # 后台推理工作器
│       └── parse_pcaps.py   # 批量解析 PCAP
├── accounts/                # 用户账户模块
├── dashboard/               # 首页仪表盘
├── traffic/                 # 流量监测（PCAP 解析）
│   ├── models.py            # 网卡、PCAP、TrafficRecord、FlowRecord
│   ├── views.py             # 列表/上传/详情
│   └── utils.py             # PCAP → Flow 解析管线
├── rules/                   # 检测规则模块
│   ├── models.py            # DetectionRule
│   ├── engine.py            # 规则引擎（JSON 模式匹配）
│   └── views.py             # CRUD + 批量操作
├── detection/               # 检测结果模块
│   ├── models.py            # DetectionEvent、Alert
│   ├── views.py             # 事件列表/预警
│   └── dl_views.py          # DL 推理集成视图
├── audit/                   # 审计日志
├── ml/                      # 深度学习模块
│   ├── model.py             # CNN-LSTM 双级注意力网络
│   ├── adversarial.py       # FGSM/PGD 对抗训练
│   ├── train.py             # 训练脚本（CIC-IDS2017）
│   └── inference.py         # Django 推理服务
├── templates/                # HTML 模板（Bootstrap 5）
├── static/css/              # 全局样式
├── media/                   # 上传的 PCAP 文件
└── requirements.txt         # Python 依赖
```

---

## 论文/答辩核心叙事

| 图对应内容 | 论文/答辩要点 |
|-----------|--------------|
| Django+MySQL+HTML | 完整 Web 系统设计与实现章节 |
| 七模块闭环 | 流量采集 → 规则/模型双通道检测 → 事件 → 预警 → 首页可视化 |
| CNN-LSTM 架构 | 网络结构设计、局部 SE-Block、全局 Attention Pooling |
| 分层自适应损失 | 类不均衡处理策略（高频/低频两级权重，per-class recall） |
| 对抗训练 | FGSM/PGD 扰动注入，提升模型鲁棒性（噪声干扰段落） |
| 线上推理 | `inference.py` + `run_workers.py` 接入 Django，与规则结果统一展示 |

---

## 常见问题

**Q: Scapy 报 "PermissionError"？**
Windows 下抓包需要管理员权限。推荐使用 PCAP 文件上传方式（无需管理员权限）。

**Q: 模型推理报 "FileNotFoundError"？**
先运行 `python ml/train.py` 生成 `best_model.pt`，推理服务会自动加载。

**Q: 训练速度太慢？**
减小 `batch_size` 或使用 `--device cuda`（需 NVIDIA 显卡 + CUDA 环境）。

**Q: MySQL 连接失败？**
检查 `.env` 配置，确认 MySQL 服务已启动，端口 3306 可访问。
