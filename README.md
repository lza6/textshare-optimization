# TextShare v5.0 Ultimate 🚀

> 顶尖的、安全加密的、实时互动的在线文本共享平台

TextShare v5.0 Ultimate 是一个基于 Glassmorphism 4.0 设计理念打造的现代化文本共享平台。它不仅继承了轻量级的优势，更引入了端到端加密 (E2E)、实时协作感知 (SSE) 和 PWA 支持，重新定义了文本共享的体验。

## ✨ v5.0 Ultimate 核心特性

### 1. 🛡️ 企业级安全 (E2E)
- **客户端加密 (AES-256)**：新增端到端加密选项。内容在浏览器使用 AES-256 算法加密后上传，服务器仅存储密文。
- **零知识架构**：没有密码，即使是服务器管理员也无法查看您的原始内容。
- **CSRF & XSS 防护**：全方位的请求伪造和跨站脚本攻击防御。

### 2. ⚡ 实时交互 (SSE)
- **实时查阅人数**：利用 Server-Sent Events (SSE) 技术，实时感知当前正在查看同一笔记的用户数量。
- **智能同步状态**：直观的同步状态指示器（雷达扫描动画）。

### 3. 🎨 极致 UI/UX
- **Glassmorphism 4.0**：精细打磨的磨砂玻璃质感，配合动态 Mesh Gradient 背景。
- **GSAP 动效**：全站集成 GSAP 动画引擎，带来丝滑顺畅的交互反馈。
- **多语言支持**：内置中文/英文一键切换，国际化体验。

### 4. 📱 PWA & 多媒体
- **PWA 支持**：支持安装到桌面或移动设备，支持离线加载。
- **多媒体集成**：支持直接拖拽图片/视频上传，并自动生成 Markdown 预览。

## 🛠️ 快速部署

### 系统要求
- PHP 7.4+
- Apache/Nginx
- 现代浏览器 (Chrome/Edge/Firefox/Safari)

### 运行
双击 `run.bat` 即可启动本地服务器（需要已安装 PHP 并添加至环境变量）。

访问地址：`http://localhost:8000`

## ⌨️ 快捷键

| 快捷键 | 功能 |
|--------|------|
| `Ctrl + S` | 立即同步保存 |
| `Ctrl + E` | 切换编辑/锁定模式 |
| `Ctrl + M` | 切换 Markdown 预览 |
| `Ctrl + F` | 沉浸式全屏模式 |
| `Ctrl + C` | 智能复制内容 |

## 📁 目录结构

```
textshare-optimization/
├── index.php          # 核心应用 (v5.0)
├── sw.js              # Service Worker (PWA)
├── manifest.json      # App Config (PWA)
├── run.bat            # 启动脚本
└── _tmp/              # 数据存储 (Flat-file)
```

## 📄 开源协议
基于 [MIT License](LICENSE) 开源。

---
**TextShare v5.0 Ultimate** - 重新定义安全与美学 ✨