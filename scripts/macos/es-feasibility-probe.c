/*
 * Copyright 2026 Luca Becci
 * SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * Isolated local feasibility probe for macOS Endpoint Security (ES).
 *
 * Purpose:
 * - Attempt to create an Endpoint Security client via `es_new_client()`.
 * - Report exact denied/unentitled/unprivileged status cleanly without fake
 *   coverage and without modifying system state or disabling SIP.
 * - When entitled and permitted, subscribe to NOTIFY process/filesystem events,
 *   spawn a controlled child fixture via `posix_spawnp()`, track sequence-number
 *   drops safely under a mutex, and print a sanitized event summary (always
 *   marking coverage INCOMPLETE because network is not covered by this probe).
 */

#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static pthread_mutex_t g_seq_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_last_global_seq = 0;
static bool g_has_seq = false;

static atomic_uint_fast64_t g_exec_events = 0;
static atomic_uint_fast64_t g_fs_events = 0;
static atomic_uint_fast64_t g_dropped_events = 0;
static atomic_int g_target_pid = 0;

static const char *es_result_name(es_new_client_result_t res) {
    switch (res) {
        case ES_NEW_CLIENT_RESULT_SUCCESS:
            return "ES_NEW_CLIENT_RESULT_SUCCESS";
        case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT:
            return "ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT";
        case ES_NEW_CLIENT_RESULT_ERR_INTERNAL:
            return "ES_NEW_CLIENT_RESULT_ERR_INTERNAL";
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
            return "ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED";
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
            return "ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED";
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
            return "ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED";
        case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
            return "ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS";
        default:
            return "ES_NEW_CLIENT_RESULT_UNKNOWN";
    }
}

static void handle_es_message(es_client_t *client, const es_message_t *msg) {
    (void)client;
    if (msg == NULL || msg->process == NULL) {
        return;
    }

    uint64_t seq = msg->global_seq_num;
    pthread_mutex_lock(&g_seq_mutex);
    if (!g_has_seq) {
        g_has_seq = true;
        g_last_global_seq = seq;
    } else if (seq > g_last_global_seq) {
        uint64_t diff = seq - g_last_global_seq;
        if (diff > 1) {
            atomic_fetch_add(&g_dropped_events, diff - 1);
        }
        g_last_global_seq = seq;
    }
    pthread_mutex_unlock(&g_seq_mutex);

    pid_t target = atomic_load(&g_target_pid);
    if (target <= 0) {
        return;
    }

    pid_t ppid = msg->process->ppid;
    pid_t self_pid = audit_token_to_pid(msg->process->audit_token);
    if (ppid != target && self_pid != target) {
        return;
    }

    switch (msg->event_type) {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            atomic_fetch_add(&g_exec_events, 1);
            break;
        case ES_EVENT_TYPE_NOTIFY_OPEN:
        case ES_EVENT_TYPE_NOTIFY_CREATE:
        case ES_EVENT_TYPE_NOTIFY_RENAME:
        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            atomic_fetch_add(&g_fs_events, 1);
            break;
        default:
            break;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <program> [args...]\n", argv[0]);
        return 2;
    }

    es_client_t *client = NULL;
    es_new_client_result_t res = es_new_client(&client, ^(es_client_t *c, const es_message_t *m) {
        handle_es_message(c, m);
    });

    printf("es_new_client_result: %s (%d)\n", es_result_name(res), (int)res);

    if (res != ES_NEW_CLIENT_RESULT_SUCCESS || client == NULL) {
        printf("coverage: incomplete\n");
        printf("observed_exec_events: 0\n");
        printf("observed_fs_events: 0\n");
        printf("dropped_events: 0\n");
        printf("blocked_reason: Endpoint Security client creation denied (%s)\n", es_result_name(res));
        return 10;
    }

    es_event_type_t events[] = {
        ES_EVENT_TYPE_NOTIFY_EXEC,
        ES_EVENT_TYPE_NOTIFY_OPEN,
        ES_EVENT_TYPE_NOTIFY_CREATE,
        ES_EVENT_TYPE_NOTIFY_RENAME,
        ES_EVENT_TYPE_NOTIFY_UNLINK,
    };
    es_return_t sub = es_subscribe(client, events, sizeof(events) / sizeof(events[0]));
    if (sub != ES_RETURN_SUCCESS) {
        es_delete_client(client);
        printf("coverage: incomplete\n");
        printf("observed_exec_events: 0\n");
        printf("observed_fs_events: 0\n");
        printf("dropped_events: 0\n");
        printf("blocked_reason: es_subscribe failed (%d)\n", (int)sub);
        return 11;
    }

    pid_t child = 0;
    int spawn_err = posix_spawnp(&child, argv[1], NULL, NULL, &argv[1], environ);
    if (spawn_err != 0) {
        es_delete_client(client);
        fprintf(stderr, "posix_spawnp failed: %d\n", spawn_err);
        return 12;
    }

    atomic_store(&g_target_pid, (int)child);
    int status = 0;
    pid_t waited = waitpid(child, &status, 0);

    /* Allow asynchronous ES notify callbacks a short drain window. */
    usleep(100000);
    es_delete_client(client);

    uint64_t exec_count = atomic_load(&g_exec_events);
    uint64_t fs_count = atomic_load(&g_fs_events);
    uint64_t dropped = atomic_load(&g_dropped_events);

    int child_exit = (waited >= 0 && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
    printf("child_exit_code: %d\n", child_exit);
    printf("observed_exec_events: %llu\n", (unsigned long long)exec_count);
    printf("observed_fs_events: %llu\n", (unsigned long long)fs_count);
    printf("dropped_events: %llu\n", (unsigned long long)dropped);
    printf("coverage: incomplete\n");
    printf("coverage_note: network connect/listen is not observed by Endpoint Security\n");
    return 0;
}
