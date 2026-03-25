绝对确定性 PDF 提示词清洗工具 (PDF-Sanitizer) 项目文档
1. 项目简介 (Project Overview)
PDF-Sanitizer 是一款极其轻量、极速且具备绝对确定性的命令行界面（CLI）工具与 AI Agent 技能组件。其核心目标是在将 PDF 文件内容提交给大语言模型（LLM）或检索增强生成（RAG）管道之前，彻底清除潜在的间接提示词注入（Indirect Prompt Injection）攻击载荷。

与依赖于概率性分类器（如 LLM-as-a-judge）的安全方案不同，本项目坚持“零信任”和“确定性”原则。它不猜测语义，而是通过物理级别的文件结构截肢和极其严格的字符白名单/黑名单机制，确保输出文本对 AI 系统具有 100% 的安全性。

2. 核心功能 (Core Features)
结构级截肢 (Level 3 CDR)：基于内容清洗与重建（Content Disarm and Reconstruction）理念，直接在对象树层面剥离 PDF 中的非可视或危险结构，包括宏、脚本、元数据字典（/Info, /Metadata）以及隐藏的可选内容组（OCG 图层）。   

Unicode 字符级纯化：内置不可见与高风险字符的硬编码黑名单，精准剔除零宽字符（如 U+200B、U+200C）和常被用于隐写术的 Unicode 标签块（U+E0000 至 U+E007F）。   

同形异义字规范化：自动应用 NFKC（Normalization Form Compatibility Composed）标准，将具有视觉欺骗性的特殊字符转换为标准 ASCII 字符 。   

动态聚光灯数据打标 (Spotlighting/Datamarking)：在文本输出时，在词汇之间交织插入随机标记或私有区字符（如 U+E000），为下游 LLM 提供不可伪造的数据边界信号，明确区分“数据”与“指令” 。   

极简集成：提供标准 UNIX 风格的 CLI 接口，并支持 JSON 格式输出，方便被任何语言编写的 Agent 工作流（如 Python, Node.js）通过子进程直接调用。

3. 技术栈选型 (Technology Stack)
为了实现“毫秒级”处理和极低的内存占用，项目采用 Rust 作为核心开发语言，并可选择编译为二进制文件或 WASM 模块。

核心语言：Rust

PDF 解析底座：lopdf (v0.38.0 或以上) - 该库不进行高开销的光栅化渲染，而是将 PDF 视为字典和对象流组成的图结构，允许在内存中直接进行极速的节点读取与删除 。   

字符处理：unicode-normalization - 用于实现严格的 NFKC 文本标准化 。   

模式匹配：regex 与 aho-corasick - 用于在绝对线性时间 O(n+m+z) 内进行多模式并行扫描，且免疫正则表达式拒绝服务攻击（ReDoS） 。   

CLI 框架：clap - 用于构建标准且强大的命令行参数解析器。

4. 程序工作流 (Workflow)
当用户或 Agent 提交一份 input.pdf 时，程序将严格按以下流水线（Pipeline）执行：

文件加载与图结构解析：通过 lopdf 将 PDF 加载至内存，构建对象树。

第一道防线：结构剥离 (Format-Breaking)

定位并删除 Document Catalog 中的元数据字典和 XMP 对象。

遍历并删除表单（/AcroForm）、书签、批注以及可见性设为 /OFF 的图层。

第二道防线：文本提取与字符纯化

从剩余的内容流中提取可见文本。

执行正则替换，删除 [\uE0000-\uE007F] 以及零宽字符等危险 Unicode 。   

使用 unicode-normalization 进行 NFKC 标准化。

第三道防线：防逃逸包装 (Spotlighting)

如果开启 --datamark 模式，在文本中插入数据标记，对清洗后的文本进行防越狱封装 。   

安全输出：根据参数，生成纯净的文本文件、JSON 报告或重新打包的 PDF，通过 stdout 返回给调用方。

5. 接口与用法 (Usage: CLI & Agent Skill)
CLI 命令行用法
程序被设计为符合 Unix 哲学的单一职责工具，支持标准输入/输出。

Bash
# 基础模式：将 PDF 清洗并提取为纯文本，供 LLM 读取
pdf-sanitizer extract input.pdf --output clean.txt

# 严格模式：开启高级 Unicode 过滤，并使用聚光灯打标
pdf-sanitizer extract input.pdf --strict --datamark --output safe_data.txt

# JSON 模式：供代码解析使用，包含清洗状态和干净文本
pdf-sanitizer extract input.pdf --format json
