/*
 * Copyright 2026 Luca Becci
 * SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * Isolated local feasibility probe for Windows Event Tracing for Windows (ETW).
 *
 * Purpose:
 * - Attempt to create a real-time ETW trace session via `StartTraceW()` and
 *   enable documented kernel providers (`Microsoft-Windows-Kernel-Process`,
 *   `Microsoft-Windows-Kernel-File`, `Microsoft-Windows-Kernel-Network`).
 * - Report exact denied-access errors cleanly (e.g. `ERROR_ACCESS_DENIED (5)`)
 *   without fake coverage and without elevating the observed child.
 * - When permitted, launch a controlled child fixture via `CreateProcessW()`
 *   with an explicit application path (`lpApplicationName`), consume real-time
 *   events in a bounded worker thread, stop the session cleanly to capture
 *   `EventsLost` and `RealTimeBuffersLost`, and print a sanitized summary
 *   (always marking coverage INCOMPLETE).
 */

#ifndef _WIN32
#error "This feasibility probe targets Windows (Win32 ETW)."
#endif

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <guiddef.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} */
static const GUID kProviderKernelProcess = {
    0x22FB2CD6, 0x0E7B, 0x422B, {0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}
};

/* Microsoft-Windows-Kernel-File {EDD08927-9CC4-4E65-B970-C2560FB5C289} */
static const GUID kProviderKernelFile = {
    0xEDD08927, 0x9CC4, 0x4E65, {0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}
};

/* Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88} */
static const GUID kProviderKernelNetwork = {
    0x7DD42A49, 0x5329, 0x4832, {0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}
};

static volatile LONG g_target_pid = 0;
static volatile LONG64 g_process_events = 0;
static volatile LONG64 g_file_events = 0;
static volatile LONG64 g_network_events = 0;

static const char *win32_error_name(ULONG code) {
    switch (code) {
        case ERROR_SUCCESS:
            return "ERROR_SUCCESS";
        case ERROR_ACCESS_DENIED:
            return "ERROR_ACCESS_DENIED";
        case ERROR_ALREADY_EXISTS:
            return "ERROR_ALREADY_EXISTS";
        case ERROR_NO_SYSTEM_RESOURCES:
            return "ERROR_NO_SYSTEM_RESOURCES";
        case ERROR_INVALID_PARAMETER:
            return "ERROR_INVALID_PARAMETER";
        default:
            return "ERROR_OTHER";
    }
}

static VOID WINAPI handle_event_record(PEVENT_RECORD record) {
    if (record == NULL) {
        return;
    }
    LONG target = InterlockedCompareExchange(&g_target_pid, 0, 0);
    if (target <= 0 || (LONG)record->EventHeader.ProcessId != target) {
        return;
    }

    const GUID *provider = &record->EventHeader.ProviderId;
    if (IsEqualGUID(provider, &kProviderKernelProcess)) {
        InterlockedIncrement64(&g_process_events);
    } else if (IsEqualGUID(provider, &kProviderKernelFile)) {
        InterlockedIncrement64(&g_file_events);
    } else if (IsEqualGUID(provider, &kProviderKernelNetwork)) {
        InterlockedIncrement64(&g_network_events);
    }
}

static DWORD WINAPI consumer_thread(LPVOID param) {
    TRACEHANDLE consumer = *(TRACEHANDLE *)param;
    (void)ProcessTrace(&consumer, 1, NULL, NULL);
    return 0;
}

typedef struct {
    EVENT_TRACE_PROPERTIES props;
    WCHAR session_name[128];
} ProbeTraceProperties;

static void init_trace_properties(ProbeTraceProperties *buf, const WCHAR *name) {
    ZeroMemory(buf, sizeof(*buf));
    buf->props.Wnode.BufferSize = (ULONG)sizeof(*buf);
    buf->props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    buf->props.Wnode.ClientContext = 1; /* QPC clock */
    buf->props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    buf->props.BufferSize = 64; /* KiB */
    buf->props.MinimumBuffers = 4;
    buf->props.MaximumBuffers = 16;
    buf->props.FlushTimer = 1;
    buf->props.LoggerNameOffset = (ULONG)offsetof(ProbeTraceProperties, session_name);
    wcsncpy_s(buf->session_name, _countof(buf->session_name), name, _TRUNCATE);
}

static ULONG stop_etw_session(
    TRACEHANDLE session_handle,
    const WCHAR *session_name,
    ProbeTraceProperties *out_stats
) {
    init_trace_properties(out_stats, session_name);
    return ControlTraceW(
        session_handle,
        session_name,
        &out_stats->props,
        EVENT_TRACE_CONTROL_STOP
    );
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) {
        fwprintf(stderr, L"usage: %ls <application-path> [arguments]\n", argv[0]);
        return 2;
    }

    const WCHAR *app_path = argv[1];
    const WCHAR *app_args = (argc >= 3) ? argv[2] : L"";

    WCHAR session_name[64];
    _snwprintf_s(
        session_name,
        _countof(session_name),
        _TRUNCATE,
        L"DriftiEtwFeasibilityProbe_%lu",
        GetCurrentProcessId()
    );

    ProbeTraceProperties props;
    init_trace_properties(&props, session_name);

    TRACEHANDLE session_handle = 0;
    ULONG start_res = StartTraceW(&session_handle, session_name, &props.props);
    printf("start_trace_result: %s (%lu)\n", win32_error_name(start_res), start_res);

    if (start_res != ERROR_SUCCESS) {
        printf("coverage: incomplete\n");
        printf("observed_process_events: 0\n");
        printf("observed_file_events: 0\n");
        printf("observed_network_events: 0\n");
        printf("events_lost: 0\n");
        printf("real_time_buffers_lost: 0\n");
        printf("blocked_reason: ETW session creation denied (%s)\n", win32_error_name(start_res));
        return 10;
    }

    const GUID *providers[] = {
        &kProviderKernelProcess,
        &kProviderKernelFile,
        &kProviderKernelNetwork,
    };
    const char *provider_names[] = {
        "Microsoft-Windows-Kernel-Process",
        "Microsoft-Windows-Kernel-File",
        "Microsoft-Windows-Kernel-Network",
    };

    ProbeTraceProperties stop_props;
    for (size_t i = 0; i < 3; ++i) {
        ULONG en = EnableTraceEx2(
            session_handle,
            providers[i],
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION,
            0xFFFFFFFFFFFFFFFFULL,
            0,
            0,
            NULL
        );
        if (en != ERROR_SUCCESS) {
            printf("provider_enable_failed: %s (%s, %lu)\n", provider_names[i], win32_error_name(en), en);
            (void)stop_etw_session(session_handle, session_name, &stop_props);
            printf("coverage: incomplete\n");
            printf("blocked_reason: ETW provider enable denied (%s)\n", provider_names[i]);
            return 11;
        }
    }

    EVENT_TRACE_LOGFILEW logfile;
    ZeroMemory(&logfile, sizeof(logfile));
    logfile.LoggerName = session_name;
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = handle_event_record;

    TRACEHANDLE consumer = OpenTraceW(&logfile);
    if (consumer == INVALID_PROCESSTRACE_HANDLE) {
        ULONG err = GetLastError();
        (void)stop_etw_session(session_handle, session_name, &stop_props);
        printf("open_trace_error: %s (%lu)\n", win32_error_name(err), err);
        printf("coverage: incomplete\n");
        return 12;
    }

    HANDLE thread = CreateThread(NULL, 0, consumer_thread, &consumer, 0, NULL);
    if (thread == NULL) {
        (void)stop_etw_session(session_handle, session_name, &stop_props);
        CloseTrace(consumer);
        printf("coverage: incomplete\n");
        return 13;
    }

    /* Build mutable command line: "\"<app_path>\" <app_args>" for CreateProcessW. */
    size_t cmd_len = wcslen(app_path) + wcslen(app_args) + 4;
    WCHAR *cmd_buf = (WCHAR *)calloc(cmd_len, sizeof(WCHAR));
    if (cmd_buf == NULL) {
        (void)stop_etw_session(session_handle, session_name, &stop_props);
        CloseTrace(consumer);
        WaitForSingleObject(thread, 2000);
        CloseHandle(thread);
        printf("coverage: incomplete\n");
        return 14;
    }
    _snwprintf_s(cmd_buf, cmd_len, _TRUNCATE, L"\"%ls\" %ls", app_path, app_args);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    DWORD child_exit = (DWORD)-1;
    BOOL timed_out = FALSE;
    BOOL spawned = CreateProcessW(
        app_path,
        cmd_buf,
        NULL,
        NULL,
        FALSE,
        CREATE_SUSPENDED,
        NULL,
        NULL,
        &si,
        &pi
    );
    free(cmd_buf);

    if (spawned) {
        InterlockedExchange(&g_target_pid, (LONG)pi.dwProcessId);
        ResumeThread(pi.hThread);
        DWORD wait_res = WaitForSingleObject(pi.hProcess, 30000);
        if (wait_res == WAIT_TIMEOUT) {
            timed_out = TRUE;
            (void)TerminateProcess(pi.hProcess, 1);
            (void)WaitForSingleObject(pi.hProcess, 5000);
        } else {
            (void)GetExitCodeProcess(pi.hProcess, &child_exit);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Short drain window for asynchronous real-time ETW buffers. */
    Sleep(250);

    ULONG stop_res = stop_etw_session(session_handle, session_name, &stop_props);
    CloseTrace(consumer);
    WaitForSingleObject(thread, 3000);
    CloseHandle(thread);

    printf("child_spawned: %s\n", spawned ? "true" : "false");
    printf("child_timed_out: %s\n", timed_out ? "true" : "false");
    printf("child_exit_code: %lu\n", child_exit);
    printf("stop_trace_result: %s (%lu)\n", win32_error_name(stop_res), stop_res);
    printf("observed_process_events: %lld\n", (long long)InterlockedCompareExchange64(&g_process_events, 0, 0));
    printf("observed_file_events: %lld\n", (long long)InterlockedCompareExchange64(&g_file_events, 0, 0));
    printf("observed_network_events: %lld\n", (long long)InterlockedCompareExchange64(&g_network_events, 0, 0));
    printf("events_lost: %lu\n", stop_res == ERROR_SUCCESS ? stop_props.props.EventsLost : 0UL);
    printf("real_time_buffers_lost: %lu\n", stop_res == ERROR_SUCCESS ? stop_props.props.RealTimeBuffersLost : 0UL);
    printf("coverage: incomplete\n");
    printf("coverage_note: ETW is asynchronous/lossy and requires correlation for file paths and failed connects\n");
    if (!spawned || timed_out) {
        return 15;
    }
    return 0;
}
