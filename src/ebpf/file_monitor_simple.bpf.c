// SPDX-License-Identifier: GPL-2.0
// Simple test eBPF program for file encryption agent testing

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "GPL";

// Simple counter map for testing
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} event_counter SEC(".maps");

// Test program that counts events
SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(void *ctx) {
    __u32 key = 0;
    __u64 *count;
    
    count = bpf_map_lookup_elem(&event_counter, &key);
    if (count) {
        (*count)++;
    }
    
    return 0;
}

// Another test tracepoint
SEC("tracepoint/syscalls/sys_enter_read")  
int trace_read(void *ctx) {
    __u32 key = 0;
    __u64 *count;
    
    count = bpf_map_lookup_elem(&event_counter, &key);
    if (count) {
        (*count)++;
    }
    
    return 0;
}