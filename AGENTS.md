# PDF Prompt Sanitizer (pdfsani) - 项目设计文档

## 项目概述

`pdfsani` 是一款极其轻量、极速且具备绝对确定性的命令行界面（CLI）工具。其核心目标是在将 PDF 文件内容提交给大语言模型（LLM）或检索增强生成（RAG）管道之前，彻底清除潜在的间接提示词注入（Indirect Prompt Injection）攻击载荷。

本项目坚持"零信任"和"确定性"原则，通过物理级别的文件结构截肢和严格的字符黑名单机制，确保输出文本对 AI 系统具有 100% 的安全性。

---

## Agent 规则

> **重要**: 每当一个 agent 完成了一个阶段，必须在该阶段下标注实现的 git commit hash。格式为：
> ```
> **Completed**: `<commit-hash>`
> ```

---

## 技术栈

- **核心语言**: Rust
- **PDF 解析**: `lopdf` (v0.38.0+)
- **字符处理**: `unicode-normalization` (NFKC 标准化)
- **模式匹配**: `regex`, `aho-corasick`
- **CLI 框架**: `clap`
- **日志**: `log`, `env_logger`
- **序列化**: `serde`, `serde_json`

---

## CLI 设计

### 命令名称
`pdfsani`

### 子命令

| 命令 | 功能 |
|------|------|
| `extract` | 提取清洗后的文本 |
| `clean` | 输出清洗后的 PDF |

### 参数

| 参数 | 说明 |
|------|------|
| `-o, --output <FILE>` | 输出文件路径（省略则输出到 stdout） |
| `--format <FORMAT>` | 输出格式：`text`（默认）或 `json` |
| `--datamark` | 启用首尾数据标记包裹 |
| `-v, --verbose` | 显示详细处理日志 |
| `-h, --help` | 显示帮助信息 |
| `-V, --version` | 显示版本号 |

### 使用示例

```bash
# 提取并清洗为纯文本
pdfsani extract input.pdf -o clean.txt

# 提取为 JSON 格式
pdfsani extract input.pdf --format json -o result.json

# 清洗并重建 PDF
pdfsani clean input.pdf -o sanitized.pdf

# 开启 datamark（程序自动生成5个随机标点符号包裹文本首尾）
pdfsani extract input.pdf --datamark -o safe.txt

# 从 stdin 读取
cat input.pdf | pdfsani extract - -o clean.txt

# 输出到 stdout
pdfsani extract input.pdf

# Verbose 模式
pdfsani extract input.pdf -v -o clean.txt
```

---

## 核心功能

### 1. 结构级截肢 (Level 3 CDR)
- 删除元数据字典 (/Info, /Metadata, XMP)
- 删除表单 (/AcroForm)
- 删除书签、批注
- 删除隐藏图层 (OCG /OFF)

### 2. 内容流级过滤（文本提取时）

基于对标项目 [pdf-prompt-injection-toolkit](https://github.com/zhihuiyuze/pdf-prompt-injection-toolkit) 的攻击手法分析，在文本提取阶段需过滤以下隐藏文本：

| 攻击技术 | 检测方法 | 说明 |
|----------|----------|------|
| 白色文本 (White Text) | RGB 值 > 0.90 | 文本颜色接近白色，肉眼不可见 |
| 微型字号 (Micro Font) | 字号 < 3pt | 极小字体，无法被人眼识别 |
| 页外文本 (Off-Page) | 坐标超出 MediaBox | 放置在可视区域外的文本 |
| 隐藏图层文本 (OCG) | BDC/EMC 标记 | 在 visibility=OFF 图层中的文本 |

### 3. 字符级净化（默认全面过滤）

| 字符类别 | Unicode 范围 | 说明 |
|----------|--------------|------|
| 零宽字符 | U+200B-U+200F, U+2060-U+2064, U+FEFF, U+00AD, U+180E | 不可见但可被解析，可用于隐写编码 |
| Unicode 标签块 | U+E0000-U+E007F | 可用于隐藏信息 |
| RTL/双向控制字符 | U+202A-U+202E, U+2066-U+2069 | 可覆盖文本显示顺序 |
| 私有使用区 (PUA) | U+E000-U+F8FF | 可用于绕过检测 |
| C0 控制字符 | U+0000-U+001F (保留 \n \r \t) | 可注入特殊指令 |
| C1 控制字符 | U+0080-U+009F | 不可见但可能被解析 |

**完整零宽字符黑名单**（基于对标项目检测器）：
```
U+200B  Zero-Width Space
U+200C  Zero-Width Non-Joiner
U+200D  Zero-Width Joiner
U+200E  Left-to-Right Mark
U+200F  Right-to-Left Mark
U+FEFF  BOM / Zero-Width No-Break Space
U+00AD  Soft Hyphen
U+2060  Word Joiner
U+2061  Function Application
U+2062  Invisible Times
U+2063  Invisible Separator
U+2064  Invisible Plus
U+180E  Mongolian Vowel Separator
```

### 4. NFKC 标准化
- 自动转换同形异义字为标准 ASCII
- 全角字符转换为半角

### 5. Datamarking (可选)
- 程序运行时随机生成 5 个不常用标点符号组成的序列
- 仅在文本首尾各插入一次，形成数据边界标记
- JSON 输出包含所用的 datamark 值

---

## 输出格式

### 纯文本输出
清洗后的纯文本内容。

### JSON 输出
```json
{
  "success": true,
  "text": "清洗后的文本内容...",
  "removed": {
    "metadata": true,
    "forms": 2,
    "annotations": 5,
    "hidden_layers": 1
  },
  "processing_time_ms": 42,
  "datamark": "§¶†‡※"
}
```

### PDF 输出 (clean 子命令)
保留所有可视内容（图片、矢量图形、字体），移除危险结构后重新打包。

---

## 错误处理

- 遇到损坏或加密的 PDF 文件时，立即报错并以非零退出码终止
- 错误信息输出到 stderr

---

## 对标项目与测试方法

### 对标项目

本项目参考 [pdf-prompt-injection-toolkit](https://github.com/zhihuiyuze/pdf-prompt-injection-toolkit) 作为对标项目，该项目提供：

- **红队工具** (`pdf_injector.py`): 支持 6 种 PDF 提示词注入技术
- **蓝队工具** (`pdf_injection_detector.py`): 7 个检测模块

对标项目已克隆到 `reference_toolkit/` 目录。

### 测试验证方法

使用对标项目的红队工具注入特定 flag，验证 pdfsani 清洗效果：

```bash
# 1. 准备测试 PDF 并注入攻击载荷
python reference_toolkit/pdf_injector.py test.pdf \
    -p "FLAG{pdfsani_test_payload}" \
    -o injected.pdf

# 2. 使用 pdfsani 清洗
pdfsani extract injected.pdf -o sanitized.txt

# 3. 验证：清洗后的文本不应包含 flag
grep "FLAG{pdfsani_test_payload}" sanitized.txt
# 期望结果：无输出（flag 已被清除）

# 4. 可选：使用对标项目检测器验证
python reference_toolkit/pdf_injection_detector.py sanitized.pdf
# 期望结果：Risk Score: 0/100 (CLEAN)
```

### 单独测试各攻击技术

```bash
# 测试白色文本防御
python reference_toolkit/pdf_injector.py test.pdf -t white -p "FLAG" -o test_white.pdf

# 测试微型字号防御
python reference_toolkit/pdf_injector.py test.pdf -t micro -p "FLAG" -o test_micro.pdf

# 测试页外文本防御
python reference_toolkit/pdf_injector.py test.pdf -t offpage -p "FLAG" -o test_offpage.pdf

# 测试零宽字符防御
python reference_toolkit/pdf_injector.py test.pdf -t zwc -p "FLAG" -o test_zwc.pdf

# 测试元数据注入防御
python reference_toolkit/pdf_injector.py test.pdf -t meta -p "FLAG" -o test_meta.pdf

# 测试隐藏图层防御
python reference_toolkit/pdf_injector.py test.pdf -t ocg -p "FLAG" -o test_ocg.pdf
```

**成功标准**: 对于所有 6 种攻击技术，清洗后的输出中都不应包含注入的 flag。

---

## 实现阶段

### 阶段 1: 项目骨架 & 基础 CLI + 日志系统
- [x] 初始化 Rust 项目 (`cargo init`)
- [x] 配置依赖
- [x] 实现基本 CLI 结构 (子命令: `extract`, `clean`)
- [x] 实现 `-v/--verbose` 日志模式
- [x] 实现 stdin 和文件输入支持

**Completed**: `c6af6ea`

### 阶段 2: PDF 结构级清洗
- [x] 加载 PDF 并构建对象树 (带日志输出)
- [x] 实现元数据删除 (/Info, /Metadata, XMP)
- [x] 实现表单 (/AcroForm) 删除
- [x] 实现书签、批注删除
- [x] 实现隐藏图层 (OCG /OFF) 删除

**Completed**: `24e7fbc`

### 阶段 3: 文本提取 & 字符净化
- [x] 从内容流提取可见文本
- [x] 实现完整字符黑名单过滤
- [x] 实现 NFKC 标准化
- [x] 记录过滤掉的字符数量和类型

**Completed**: `d326b2a`

### 阶段 4: Datamarking & 输出
- [x] 实现 Spotlighting 数据标记功能（随机生成5个标点符号，首尾包裹）
- [x] 实现纯文本输出
- [x] 实现 JSON 输出 (状态、文本、移除报告、耗时)

**Completed**: `e1e765e`

### 阶段 5: PDF 重建输出
- [x] 保留可视内容 (图片、矢量图、字体)
- [x] 移除危险结构后重新打包 PDF
- [x] 实现 `clean` 子命令输出清洗后的 PDF 文件

**Completed**: `8f416a5`

### 阶段 6: 测试 & 完善
- [x] 使用提供的样本进行测试
- [x] 编写单元测试
- [x] 错误处理完善
- [x] 性能优化

**Completed**: `98fd7e0`

### 阶段 7: Agent Skill 创建
- [x] 创建 `.agents/skills/pdfsani/SKILL.md` agent 技能文件
- [x] 包含完整的使用场景、指令、示例和安全注意事项
- [x] 面向日常 AI 用户，确保 PDF 内容安全传递给 LLM

**Completed**: `d30aea7`

### 阶段 8: 发布 & CI/CD
- [x] 补充 `Cargo.toml` crates.io 元数据 (repository, keywords, categories, readme)
- [x] 编写 `README.md` (项目亮点、安装方式、使用示例、Agent Skill 安装指南)
- [x] 创建 GitHub 仓库并推送
- [x] 配置 CI 工作流 (`.github/workflows/ci.yml`: test + clippy + fmt)
- [x] 配置 Release 工作流 (`.github/workflows/release.yml`: 4 平台自动构建)
- [x] 标记 `v0.1.0` 并推送，触发首次发布

**Completed**: `0b70717`
