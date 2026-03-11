/**
 * @file hasher.c
 * @brief High-performance File Integrity Tool (Calculation & Verification) for Windows.
 * @details
 * - Algorithm: SHA-1 (via Windows CNG BCrypt).
 * - Optimization: Multi-threading (Thread Pool), Large I/O Buffer, Sequential Scan.
 * - Encoding: Unicode (wchar_t).
 * - Compiler: MSVC (Visual Studio).
 * - UI: Multi-line Dashboard with IO/CPU Stats.
 *
 * @usage
 * 1. Calculate: program.exe -calc <directory> <snapshot_file>
 * 2. Verify:    program.exe -verify <directory> <snapshot_file>
 */

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <bcrypt.h>
#include <process.h>
#include <conio.h>
#include <fcntl.h>
#include <io.h>

 // Link against the Cryptography Next Generation library
#pragma comment(lib, "bcrypt.lib")

// --- Constants & Config ---
#define HASH_ALGO BCRYPT_SHA1_ALGORITHM
#define HASH_LEN 20
#define FILE_BUFFER_SIZE (1024 * 1024) // 1MB Buffer
#define MAX_QUEUE_SIZE 2000
#define MAX_WORKERS 64
#define LARGE_FILE_THRESHOLD (200 * 1024 * 1024) // 200MB threshold for UI hint

// --- Data Structures ---

typedef struct {
    wchar_t filepath[MAX_PATH];
    wchar_t relpath[MAX_PATH];
    unsigned long long filesize;
} FileTask;

typedef struct {
    FileTask* tasks;
    int capacity;
    int head;
    int tail;
    int count;
    int finish_signal;
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_not_empty;
    CONDITION_VARIABLE cv_not_full;
} TaskQueue;

typedef struct {
    wchar_t relpath[MAX_PATH];
    unsigned char hash[HASH_LEN];
    int found_on_disk;
    int is_corrupted; // [新增] 用于标记是否损坏
} FileRecord;

typedef struct {
    wchar_t dirPath[MAX_PATH];
} ScannerArgs;

// [新增] 用于存储新增文件的链表节点
typedef struct FileNode {
    wchar_t path[MAX_PATH];
    struct FileNode* next;
} FileNode;

// --- Global Statistics ---
volatile long long g_total_bytes = 0;
volatile long long g_processed_bytes = 0;
volatile long long g_processed_files = 0;
volatile long long g_total_files_discovered = 0;
volatile long long g_files_corrupted = 0;
volatile long long g_files_missing = 0;
volatile long long g_files_new = 0;

// UI Related Globals
wchar_t g_large_file_msg[MAX_PATH] = { 0 }; // Stores name of a large file currently being processed
COORD g_console_start_pos; // Starting position for the dashboard
DWORD g_start_tick = 0; // [新增] 全局起始时间戳

// Shared Resources
TaskQueue g_queue;
CRITICAL_SECTION g_cs_output;
CRITICAL_SECTION g_cs_ui; // Dedicated lock for UI string updates
CRITICAL_SECTION g_cs_new_files; // [新增] 新文件的专用锁

// Verification DB
FileRecord* g_snapshot_db = NULL;
FileNode* g_new_files_head = NULL; // [新增] 新文件链表头
size_t g_snapshot_count = 0;
int g_is_verify_mode = 0;

// --- Helper Functions ---

void QueueInit(TaskQueue* q, int capacity) {
    q->tasks = (FileTask*)malloc(sizeof(FileTask) * capacity);
    q->capacity = capacity;
    q->head = 0;
    q->tail = 0;
    q->count = 0;
    q->finish_signal = 0;
    InitializeCriticalSection(&q->cs);
    InitializeConditionVariable(&q->cv_not_empty);
    InitializeConditionVariable(&q->cv_not_full);
}

void QueuePush(TaskQueue* q, FileTask task) {
    EnterCriticalSection(&q->cs);
    while (q->count == q->capacity) {
        SleepConditionVariableCS(&q->cv_not_full, &q->cs, INFINITE);
    }
    q->tasks[q->tail] = task;
    q->tail = (q->tail + 1) % q->capacity;
    q->count++;
    WakeConditionVariable(&q->cv_not_empty);
    LeaveCriticalSection(&q->cs);
}

int QueuePop(TaskQueue* q, FileTask* task) {
    EnterCriticalSection(&q->cs);
    while (q->count == 0) {
        if (q->finish_signal) {
            LeaveCriticalSection(&q->cs);
            return 0;
        }
        SleepConditionVariableCS(&q->cv_not_empty, &q->cs, INFINITE);
    }
    *task = q->tasks[q->head];
    q->head = (q->head + 1) % q->capacity;
    q->count--;
    WakeConditionVariable(&q->cv_not_full);
    LeaveCriticalSection(&q->cs);
    return 1;
}

void QueueFinish(TaskQueue* q) {
    EnterCriticalSection(&q->cs);
    q->finish_signal = 1;
    WakeAllConditionVariable(&q->cv_not_empty);
    LeaveCriticalSection(&q->cs);
}

void BytesToHex(const unsigned char* bytes, int len, wchar_t* output) {
    for (int i = 0; i < len; i++) {
        swprintf(output + (i * 2), 3, L"%02x", bytes[i]);
    }
    output[len * 2] = 0;
}

// --- Stats Helpers ---

// [新增] 格式化时间助手函数
void FormatTime(double seconds, wchar_t* out_buf) {
    int h = (int)(seconds / 3600);
    int m = (int)((seconds - h * 3600) / 60);
    int s = (int)(seconds - h * 3600 - m * 60);
    swprintf(out_buf, 20, L"%02d:%02d:%02d", h, m, s);
}

double GetCpuUsage() {
    static FILETIME prevIdle = { 0 }, prevKernel = { 0 }, prevUser = { 0 };
    FILETIME idle, kernel, user;

    if (!GetSystemTimes(&idle, &kernel, &user)) return 0.0;

    ULONGLONG idleTime = ((ULONGLONG)idle.dwHighDateTime << 32) | idle.dwLowDateTime;
    ULONGLONG kernelTime = ((ULONGLONG)kernel.dwHighDateTime << 32) | kernel.dwLowDateTime;
    ULONGLONG userTime = ((ULONGLONG)user.dwHighDateTime << 32) | user.dwLowDateTime;

    ULONGLONG prevIdleTime = ((ULONGLONG)prevIdle.dwHighDateTime << 32) | prevIdle.dwLowDateTime;
    ULONGLONG prevKernelTime = ((ULONGLONG)prevKernel.dwHighDateTime << 32) | prevKernel.dwLowDateTime;
    ULONGLONG prevUserTime = ((ULONGLONG)prevUser.dwHighDateTime << 32) | prevUser.dwLowDateTime;

    ULONGLONG diffIdle = idleTime - prevIdleTime;
    ULONGLONG diffKernel = kernelTime - prevKernelTime;
    ULONGLONG diffUser = userTime - prevUserTime;

    prevIdle = idle;
    prevKernel = kernel;
    prevUser = user;

    ULONGLONG totalSystem = diffKernel + diffUser;
    if (totalSystem == 0) return 0.0;

    return (double)(totalSystem - diffIdle) * 100.0 / totalSystem;
}

// --- Hashing & Logic ---

int ComputeHash(const wchar_t* filepath, unsigned char* out_hash, unsigned long long fileSize) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    unsigned char* buffer = NULL;
    int success = 0;
    DWORD bytesRead = 0;

    // UI Hint for large files
    int isLarge = fileSize > LARGE_FILE_THRESHOLD;
    if (isLarge) {
        EnterCriticalSection(&g_cs_ui);
        wcscpy(g_large_file_msg, filepath); // Just show full path or filename
        LeaveCriticalSection(&g_cs_ui);
    }

    hFile = CreateFileW(filepath, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);

    if (hFile == INVALID_HANDLE_VALUE) goto cleanup_ui;

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, HASH_ALGO, NULL, 0))) goto cleanup_ui;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) goto cleanup_ui;

    buffer = (unsigned char*)malloc(FILE_BUFFER_SIZE);
    if (!buffer) goto cleanup_ui;

    while (ReadFile(hFile, buffer, FILE_BUFFER_SIZE, &bytesRead, NULL) && bytesRead > 0) {
        if (!BCRYPT_SUCCESS(BCryptHashData(hHash, buffer, bytesRead, 0))) goto cleanup_ui;
        InterlockedAdd64(&g_processed_bytes, bytesRead);
    }

    if (!BCRYPT_SUCCESS(BCryptFinishHash(hHash, out_hash, HASH_LEN, 0))) goto cleanup_ui;

    success = 1;

cleanup_ui:
    // Clear large file message if we were the one who set it (simple check matches filename)
    if (isLarge) {
        EnterCriticalSection(&g_cs_ui);
        if (wcscmp(g_large_file_msg, filepath) == 0) {
            g_large_file_msg[0] = 0;
        }
        LeaveCriticalSection(&g_cs_ui);
    }

    if (buffer) free(buffer);
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    return success;
}

FileRecord* FindRecord(const wchar_t* relpath) {
    // Note: For millions of files, use a Hash Table or B-Search. Linear is O(N) per file.
    // Keeping linear here for code brevity as per request constraints.
    for (size_t i = 0; i < g_snapshot_count; i++) {
        if (wcscmp(g_snapshot_db[i].relpath, relpath) == 0) {
            return &g_snapshot_db[i];
        }
    }
    return NULL;
}

unsigned __stdcall WorkerThread(void* arg) {
    FileTask task;
    unsigned char hash[HASH_LEN];
    FILE* recordFile = (FILE*)arg;

    while (QueuePop(&g_queue, &task)) {
        if (ComputeHash(task.filepath, hash, task.filesize)) {
            EnterCriticalSection(&g_cs_output);
            if (!g_is_verify_mode) {
                wchar_t hex[HASH_LEN * 2 + 1];
                BytesToHex(hash, HASH_LEN, hex);
                fwprintf(recordFile, L"%s|%s\n", hex, task.relpath);
            }
            else {
                FileRecord* rec = FindRecord(task.relpath);
                if (rec) {
                    rec->found_on_disk = 1;
                    if (memcmp(rec->hash, hash, HASH_LEN) != 0) {
                        rec->is_corrupted = 1; // [新增] 标记此文件已损坏
                        InterlockedIncrement64(&g_files_corrupted);
                    }
                }
                else {
                    InterlockedIncrement64(&g_files_new);
                    // [新增] 记录新增文件路径到链表
                    FileNode* node = (FileNode*)malloc(sizeof(FileNode));
                    if (node) {
                        wcscpy(node->path, task.relpath);
                        EnterCriticalSection(&g_cs_new_files);
                        node->next = g_new_files_head;
                        g_new_files_head = node;
                        LeaveCriticalSection(&g_cs_new_files);
                    }
                }
            }
            LeaveCriticalSection(&g_cs_output);
        }
        else {
            // Error handling
        }
        InterlockedIncrement64(&g_processed_files);
    }
    return 0;
}

void ScanDirectory(const wchar_t* base_dir, const wchar_t* current_dir) {
    wchar_t search_path[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE hFind;
    swprintf(search_path, MAX_PATH, L"%s\\*", current_dir);
    hFind = FindFirstFileW(search_path, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        wchar_t full_path[MAX_PATH];
        swprintf(full_path, MAX_PATH, L"%s\\%s", current_dir, fd.cFileName);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ScanDirectory(base_dir, full_path);
        }
        else {
            FileTask task;
            wcscpy(task.filepath, full_path);
            size_t base_len = wcslen(base_dir);
            if (full_path[base_len] == L'\\') base_len++;
            wcscpy(task.relpath, full_path + base_len);
            task.filesize = ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;

            InterlockedAdd64(&g_total_bytes, task.filesize);
            InterlockedIncrement64(&g_total_files_discovered);
            QueuePush(&g_queue, task);
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
}

unsigned __stdcall ScannerThreadFunc(void* arg) {
    ScannerArgs* args = (ScannerArgs*)arg;
    ScanDirectory(args->dirPath, args->dirPath);
    QueueFinish(&g_queue);
    free(args);
    return 0;
}

// --- Dashboard UI ---

void DrawProgressBar(int width, double percent) {
    int pos = (int)(width * percent);
    wprintf(L"[");
    for (int i = 0; i < width; ++i) {
        if (i < pos) wprintf(L"=");
        else if (i == pos) wprintf(L">");
        else wprintf(L" ");
    }
    wprintf(L"] %.1f%%", percent * 100.0);
}

void PrintDashboard() {
    static long long prev_bytes = 0;
    static DWORD prev_tick = 0;

    DWORD current_tick = GetTickCount();
    DWORD dt = current_tick - prev_tick;
    if (dt == 0) dt = 1;

    // Stats Calc
    long long current_bytes = g_processed_bytes;
    double mb_s = (double)(current_bytes - prev_bytes) / (1024.0 * 1024.0) / (dt / 1000.0);
    double cpu = GetCpuUsage();

    // [新增] 计算已用时间
    double elapsed_sec = (current_tick - g_start_tick) / 1000.0;
    wchar_t elapsed_str[20];
    FormatTime(elapsed_sec, elapsed_str);

    prev_bytes = current_bytes;
    prev_tick = current_tick;

    EnterCriticalSection(&g_cs_output); // Lock console output

    // Reset Cursor to Start Position
    SetConsoleCursorPosition(GetStdHandle(STD_OUTPUT_HANDLE), g_console_start_pos);

    // --- Line 1: Statistics ---
    // Clear line (增加覆盖长度以防信息变长导致旧字符残留)
    wprintf(L"\r                                                                                                                        \r");
    wprintf(L"IO Speed: %6.1f MB/s | CPU: %5.1f%% | Files: %lld processed",
        mb_s, cpu, g_processed_files);

    // --- Line 2: Main Progress ---
    wprintf(L"\n                                                                                                                        \r");
    if (!g_is_verify_mode) {
        if (!g_queue.finish_signal) {
            wprintf(L"Calc:   [ Discovering files... ] %lld processed / %lld queued | Time: %s | ETA: --:--:--",
                g_processed_files, g_total_files_discovered, elapsed_str);
        }
        else {
            double progress = 0;
            if (g_total_files_discovered > 0) progress = (double)g_processed_files / g_total_files_discovered;
            if (progress > 1.0) progress = 1.0;

            // [新增] 计算并格式化预计剩余时间
            wchar_t eta_str[20] = L"--:--:--";
            if (progress > 0 && progress < 1.0) {
                double eta_sec = (elapsed_sec / progress) - elapsed_sec;
                FormatTime(eta_sec, eta_str);
            }
            else if (progress >= 1.0) {
                wcscpy(eta_str, L"00:00:00");
            }

            wprintf(L"Calc:   ");
            DrawProgressBar(40, progress);
            wprintf(L" (%lld/%lld) | Time: %s | ETA: %s", g_processed_files, g_total_files_discovered, elapsed_str, eta_str);
        }
    }
    else {
        // Verify Mode Bar 1: Processed / Snapshot Total
        double progress = 0;
        long long verified_count = g_processed_files - g_files_new;
        if (verified_count < 0) verified_count = 0;

        if (g_snapshot_count > 0) progress = (double)verified_count / g_snapshot_count;
        if (progress > 1.0) progress = 1.0;

        // [新增] 计算并格式化预计剩余时间
        wchar_t eta_str[20] = L"--:--:--";
        if (progress > 0 && progress < 1.0) {
            double eta_sec = (elapsed_sec / progress) - elapsed_sec;
            FormatTime(eta_sec, eta_str);
        }
        else if (progress >= 1.0) {
            wcscpy(eta_str, L"00:00:00");
        }

        wprintf(L"Check:  ");
        DrawProgressBar(40, progress);
        wprintf(L" (%lld/%lld) | Time: %s | ETA: %s", verified_count, g_snapshot_count, elapsed_str, eta_str);
    }

    // --- Line 3: Verify Details or Empty ---
    wprintf(L"\n                                                                                                                        \r");
    if (g_is_verify_mode) {
        wprintf(L"Status: OK: %lld | Corrupted: %lld | New: %lld | Missing: (Calc at end)",
            g_processed_files - g_files_corrupted - g_files_new, g_files_corrupted, g_files_new);
    }

    // --- Line 4: Large File Hint ---
    wprintf(L"\n                                                                                                                        \r");
    EnterCriticalSection(&g_cs_ui);
    if (g_large_file_msg[0] != 0) {
        // Truncate if too long for one line
        if (wcslen(g_large_file_msg) > 70) {
            wprintf(L"Processing large file: ...%s", g_large_file_msg + wcslen(g_large_file_msg) - 60);
        }
        else {
            wprintf(L"Processing large file: %s", g_large_file_msg);
        }
    }
    LeaveCriticalSection(&g_cs_ui);

    LeaveCriticalSection(&g_cs_output);
}

void LoadSnapshot(const wchar_t* file) {
    FILE* f = _wfopen(file, L"r, ccs=UTF-8");
    if (!f) {
        wprintf(L"Error: Could not open snapshot file %s\n", file);
        exit(1);
    }
    // Simple load logic (allocate arbitrary large buffer for demo)
    g_snapshot_db = (FileRecord*)malloc(sizeof(FileRecord) * 200000);
    g_snapshot_count = 0;
    wchar_t line[MAX_PATH + 100];
    wchar_t* context = NULL;
    while (fgetws(line, sizeof(line) / sizeof(wchar_t), f)) {
        wchar_t* token = wcstok(line, L"|\n", &context);
        if (!token) continue;
        wchar_t* hex = token;
        unsigned char bytes[HASH_LEN];
        for (int i = 0; i < HASH_LEN; i++) {
            wchar_t byteStr[3] = { hex[i * 2], hex[i * 2 + 1], 0 };
            bytes[i] = (unsigned char)wcstol(byteStr, NULL, 16);
        }
        token = wcstok(NULL, L"|\n", &context);
        if (!token) continue;
        FileRecord* rec = &g_snapshot_db[g_snapshot_count];
        memcpy(rec->hash, bytes, HASH_LEN);
        wcscpy(rec->relpath, token);
        rec->found_on_disk = 0;
        rec->is_corrupted = 0; // [新增] 初始化状态
        g_snapshot_count++;
    }
    fclose(f);
    wprintf(L"Loaded %zu records from snapshot.\n", g_snapshot_count);
}

void ResetConsole()
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    CONSOLE_SCREEN_BUFFER_INFO csbi;
    GetConsoleScreenBufferInfo(hOut, &csbi);

    DWORD cellCount = csbi.dwSize.X * csbi.dwSize.Y;
    DWORD count;
    COORD homeCoords = { 0, 0 };

    // 清空整个 buffer
    FillConsoleOutputCharacter(hOut, L' ', cellCount, homeCoords, &count);
    FillConsoleOutputAttribute(hOut, csbi.wAttributes, cellCount, homeCoords, &count);

    // 把窗口移动到顶部
    SMALL_RECT windowSize = csbi.srWindow;
    windowSize.Top = 0;
    windowSize.Bottom = windowSize.Bottom - csbi.srWindow.Top;
    SetConsoleWindowInfo(hOut, TRUE, &windowSize);

    // 光标回到 0,0
    SetConsoleCursorPosition(hOut, homeCoords);
}

// --- Main ---

int wmain(int argc, wchar_t* argv[]) {
    _setmode(_fileno(stdout), _O_U16TEXT);

    if (argc < 4) {
        wprintf(L"Usage: %s -calc/-verify <dir> <snapshot>\n", argv[0]);
        return 1;
    }

    wchar_t* mode = argv[1];
    wchar_t* dirPath = argv[2];
    wchar_t* snapPath = argv[3];
    FILE* outFile = NULL;

    if (wcscmp(mode, L"-calc") == 0) {
        g_is_verify_mode = 0;
        outFile = _wfopen(snapPath, L"w, ccs=UTF-8");
        if (!outFile)
        {
            wprintf(L"Can't create file %ws\n", snapPath);
            return 1;
        }
    }
    else if (wcscmp(mode, L"-verify") == 0) {
        g_is_verify_mode = 1;
        LoadSnapshot(snapPath);
    }
    else
    {
        return 1;
    }
    ResetConsole();


    QueueInit(&g_queue, MAX_QUEUE_SIZE);
    InitializeCriticalSection(&g_cs_output);
    InitializeCriticalSection(&g_cs_ui);
    InitializeCriticalSection(&g_cs_new_files); // [新增] 初始化锁

    SYSTEM_INFO sysinfo;
    GetSystemInfo(&sysinfo);
    int numThreads = sysinfo.dwNumberOfProcessors;
    if (numThreads > MAX_WORKERS) numThreads = MAX_WORKERS;
    BOOL bCDROM = FALSE;

    if (GetDriveType(dirPath) == DRIVE_CDROM)
    {
        wprintf(L"CD/DVD/BD ROM Detected, forced to use single thread\n");
        numThreads = 1;
        bCDROM = TRUE;
    }

    if (argc >= 5)
    {
        int userThreads = _wtoi(argv[4]);
        if (userThreads > 0)
        {
            numThreads = userThreads;

            if (bCDROM)
            {
                wprintf(L"WARNING!! Disc rom detected but the thread number get overridden, this may cause unstable and slow reading\n");
            }
        }
    }

    // Prepare Console for UI
    wprintf(L"Starting %d threads...\n", numThreads);
    wprintf(L"Scanning directory: %s\n\n", dirPath);

    // Save cursor position for Dashboard
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi);
    g_console_start_pos = csbi.dwCursorPosition;

    // Reserve lines for dashboard
    wprintf(L"\n\n\n\n");

    g_start_tick = GetTickCount(); // [新增] 记录开始时间点

    HANDLE* threads = (HANDLE*)malloc(sizeof(HANDLE) * numThreads);
    for (int i = 0; i < numThreads; i++) {
        threads[i] = (HANDLE)_beginthreadex(NULL, 0, WorkerThread, (void*)outFile, 0, NULL);
    }

    ScannerArgs* scanArgs = (ScannerArgs*)malloc(sizeof(ScannerArgs));
    wcscpy(scanArgs->dirPath, dirPath);
    HANDLE hScanner = (HANDLE)_beginthreadex(NULL, 0, ScannerThreadFunc, (void*)scanArgs, 0, NULL);

    int all_threads_done = 0;
    while (!all_threads_done) {
        PrintDashboard(); // New UI Function

        DWORD result = WaitForMultipleObjects(numThreads, threads, TRUE, 300); // 300ms refresh rate
        if (result >= WAIT_OBJECT_0 && result < WAIT_OBJECT_0 + numThreads) {
            all_threads_done = 1;
        }
    }

    WaitForSingleObject(hScanner, INFINITE);
    CloseHandle(hScanner);

    // Final refresh
    PrintDashboard();

    // Move cursor below dashboard
    g_console_start_pos.Y += 5;
    SetConsoleCursorPosition(GetStdHandle(STD_OUTPUT_HANDLE), g_console_start_pos);

    wprintf(L"\nDone.\n");

    // [新增] 计算和打印最终性能统计结果
    DWORD total_ticks = GetTickCount() - g_start_tick;
    double total_sec = total_ticks / 1000.0;
    if (total_sec < 0.001) total_sec = 0.001; // 防止时间过短产生除以 0 的错误
    double avg_mb_s = (double)g_processed_bytes / (1024.0 * 1024.0) / total_sec;
    wchar_t total_time_str[20];
    FormatTime(total_sec, total_time_str);

    wprintf(L"\n--- Performance Summary ---\n");
    wprintf(L"Total Time:    %s (%.1f seconds)\n", total_time_str, total_sec);
    wprintf(L"Average Speed: %.1f MB/s\n", avg_mb_s);
    wprintf(L"Total Data:    %.1f MB\n", (double)g_processed_bytes / (1024.0 * 1024.0));

    if (g_is_verify_mode) {
        wprintf(L"\n--- Verification Report ---\n");

        // [新增] 打印损坏文件列表
        int found_corrupted = 0;
        for (size_t i = 0; i < g_snapshot_count; i++) {
            if (g_snapshot_db[i].is_corrupted) {
                if (!found_corrupted) {
                    wprintf(L"\n[CORRUPTED FILES]\n");
                    found_corrupted = 1;
                }
                wprintf(L" * %s\n", g_snapshot_db[i].relpath);
            }
        }

        // [保留] 打印缺失文件列表
        int found_missing = 0;
        for (size_t i = 0; i < g_snapshot_count; i++) {
            if (g_snapshot_db[i].found_on_disk == 0) {
                if (!found_missing) {
                    wprintf(L"\n[MISSING FILES]\n");
                    found_missing = 1;
                }
                wprintf(L" - %s\n", g_snapshot_db[i].relpath);
                g_files_missing++;
            }
        }

        // [保留] 打印新增文件列表
        if (g_new_files_head) {
            wprintf(L"\n[NEW FILES]\n");
            FileNode* curr = g_new_files_head;
            while (curr) {
                wprintf(L" + %s\n", curr->path);
                curr = curr->next;
            }
        }

        wprintf(L"\n---------------------------\n");
        wprintf(L"Corrupted: %lld\n", g_files_corrupted);
        wprintf(L"Missing:   %lld\n", g_files_missing);
        wprintf(L"New:       %lld\n", g_files_new);
    }

    if (outFile) fclose(outFile);
    for (int i = 0; i < numThreads; i++) CloseHandle(threads[i]);
    free(threads);
    free(g_queue.tasks);
    if (g_snapshot_db) free(g_snapshot_db);

    // [保留] 清理新文件链表
    FileNode* curr = g_new_files_head;
    while (curr) {
        FileNode* next = curr->next;
        free(curr);
        curr = next;
    }

    DeleteCriticalSection(&g_queue.cs);
    DeleteCriticalSection(&g_cs_output);
    DeleteCriticalSection(&g_cs_ui);
    DeleteCriticalSection(&g_cs_new_files); // [保留] 删除锁

    return 0;
}