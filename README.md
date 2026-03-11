TurboHash-Win 🚀

TurboHash-Win is an ultra-fast, native Windows file integrity and hashing tool. Written in pure C and powered by the Win32 API and Cryptography Next Generation (CNG), it is meticulously engineered to push modern NVMe SSDs and multi-core CPUs to their absolute limits while remaining lightweight and standalone.

English | 中文说明

<a id="english"></a>

🌟 Why TurboHash-Win? (Technical Highlights)

Unlike standard hashing utilities (which are often single-threaded or bottlenecked by high-level languages), TurboHash-Win is built with Hardware Sympathy at its core. It deeply analyzes the execution environment to optimize I/O and CPU scheduling:

CNG Hardware Acceleration: Replaces bloated 3rd-party crypto libraries with Windows Native CNG (Bcrypt). This allows the OS to automatically route SHA-1 calculations to hardware-accelerated instructions (like Intel SHA-NI) if available, achieving near-zero crypto overhead.

Producer-Consumer Concurrency: Features a custom thread-pool architecture using Win32 CONDITION_VARIABLE and CRITICAL_SECTION. The scanner thread acts as a producer, non-blockingly feeding a task queue to $N$ worker threads, ensuring CPU cores never idle.

Lock-Free Statistics: Global counters (bytes processed, files scanned) are updated using atomic operations (InterlockedAdd64, InterlockedIncrement64), eliminating thread contention and lock convoys during high-concurrency hashing.

Deep I/O Optimization:

Uses a dedicated 1MB I/O buffer per thread.

Injects FILE_FLAG_SEQUENTIAL_SCAN into CreateFileW, explicitly instructing the Windows Cache Manager to aggressively pre-fetch (read-ahead) sectors from the disk.

Mechanical Drive Protection (CD/DVD/BD): Automatically detects Optical Drives via GetDriveType. If a CD/DVD/BD is detected, it falls back to a single-threaded mode to prevent catastrophic head thrashing, laser wear, and massive speed drops.

Flicker-Free "htop-like" Dashboard: Bypasses the slow system("cls") by directly manipulating the Windows Console Buffer (SetConsoleCursorPosition). It parses CPU times via GetSystemTimes to render a real-time, zero-flicker UI with I/O speeds, CPU usage, and smoothed byte-based progress bars.

🛠️ Key Features

Two Operating Modes: -calc (Generate Snapshot) and -verify (Check Integrity).

Comprehensive Verification: Instantly reports Corrupted Files (hash mismatches), Missing Files (in snapshot but not on disk), and New Files (on disk but not in snapshot).

Active Large File Monitoring: Detects and highlights files larger than 200MB currently being processed by the thread pool.

True Unicode Support: Native wchar_t implementation ensures flawless execution across deeply nested directories and internationalized file names.

Zero Dependencies: A single .c file compiling down to a tiny, portable .exe.

🚀 Quick Start

Compilation

Requires MSVC (Visual Studio) or the MSVC Build Tools.

cl hasher.c /link bcrypt.lib /out:turbohash.exe


Usage

1. Calculate / Generate Snapshot
Recursively scans C:\MyData, calculates SHA-1 for all files, and outputs to snapshot.txt.

turbohash.exe -calc C:\MyData snapshot.txt


2. Verify Integrity
Cross-references the live directory against the snapshot.

turbohash.exe -verify C:\MyData snapshot.txt


3. Advanced: Override Thread Count
Forces the tool to use 16 threads (Useful for extreme NVMe RAID arrays).

turbohash.exe -calc C:\MyData snapshot.txt 16


<a id="chinese"></a>

🌟 为什么选择 TurboHash-Win？ (硬核技术解析)

市面上大多数文件哈希工具往往是单线程的，或者受限于高级语言的运行时代价。TurboHash-Win 采用纯 C 语言结合 Win32 核心 API 编写，其核心设计理念是**“硬件同理心 (Hardware Sympathy)”**，旨在榨干现代多核 CPU 和 NVMe 固态硬盘的最后一丝性能：

CNG 原生硬件加速: 摒弃了臃肿的第三方密码库（如 OpenSSL），直接调用 Windows 操作系统底层的 CNG (Cryptography Next Generation) 接口。这使得系统能够在底层自动调用 CPU 硬件加速指令集（如 Intel SHA-NI），将哈希计算的 CPU 消耗降至最低。

高级并发调度 (生产者-消费者模型): 内部实现了一个完全自定义的线程池。利用 Win32 CONDITION_VARIABLE (条件变量) 和临界区构建了一个极低延迟的任务队列。目录扫描线程作为“生产者”极速下发任务，多个工作线程作为“消费者”疯狂榨取 CPU 算力。

无锁编程 (Lock-Free) 统计: 所有的全局状态（如已处理字节数、文件数）均通过原子操作 (InterlockedAdd64 等) 更新。在每秒处理上万个小文件的极端高并发场景下，彻底消除了锁竞争 (Lock Contention)。

极致的 I/O 压榨:

为每个工作线程分配高达 1MB 的专属 I/O 缓冲区。

在 CreateFileW 阶段注入 FILE_FLAG_SEQUENTIAL_SCAN 标志，直接命令 Windows 缓存管理器 (Cache Manager) 开启激进的底层预读 (Read-ahead) 策略。

物理磁头保护机制 (光驱/机械盘): 极具工程经验的设计。程序启动时会调用 GetDriveType 探测磁盘类型。一旦发现目标路径位于 CD/DVD/BD 光驱，将强制降级为单线程读取。这避免了多线程并发导致光头疯狂寻道（Thrashing）、读写极度卡顿甚至损坏硬件。

无闪烁的终端仪表盘 (类 htop 体验): 彻底告别低效且闪烁的 system("cls") 清屏。通过调用 GetSystemTimes 自行计算 CPU 真实利用率，并利用 SetConsoleCursorPosition 直接操纵控制台缓冲区游标，实现了 60FPS 级别的平滑数据刷新。进度条采用基于真实字节 (Byte-based) 的计算法，完美解决了遇到大文件时进度条“卡死”或跳跃的痛点。

🛠️ 核心功能亮点

双重运行模式: 支持 -calc (生成基准快照) 与 -verify (执行完整性校验)。

全景校验报告: 校验完成后，自动整理并输出三个维度的报告：

Corrupted (损坏文件): 哈希值不匹配的被篡改文件（精确记录路径）。

Missing (缺失文件): 快照中存在但当前磁盘已丢失的文件。

New (新增文件): 磁盘中悄悄新增的未记录文件。

大文件雷达: 当检测到工作线程正在处理超过 200MB 的大文件时，UI 面板会高亮显示正在处理的文件路径，缓解用户的等待焦虑。

完美的中文字符及长路径支持: 全局基于 Unicode (wchar_t) 规范开发，底层开启 _O_U16TEXT 控制台模式，无惧任何多国语言文件名或超深层级的目录结构。

零依赖: 仅一个单纯的 .c 源文件，编译后为一个体积仅数十 KB 且无需任何运行库即可在任何现代 Windows 上运行的绿色可执行文件。

🚀 快速上手

编译指令

需使用 MSVC (Visual Studio) 编译器，并链接底层的 bcrypt.lib。

cl hasher.c /link bcrypt.lib /out:turbohash.exe


使用方法

1. 生成基准快照 (Calc)
递归扫描 D:\备份数据 下的所有文件，计算 SHA-1 并保存到 snapshot.txt。

turbohash.exe -calc D:\备份数据 snapshot.txt


2. 校验文件完整性 (Verify)
将当前目录的实际情况与之前生成的快照进行逐字节比对。

turbohash.exe -verify D:\备份数据 snapshot.txt


3. 进阶：强制指定线程数
手动覆盖系统自动检测的核心数，强制使用 16 个线程（适合高端阵列环境测试）。

turbohash.exe -calc D:\备份数据 snapshot.txt 16


📜 许可证 (License)

本项目基于 MIT License 协议开源。
