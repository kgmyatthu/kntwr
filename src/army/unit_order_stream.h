#pragma once
// Diagnostic-only runtime -> launcher queue. No kntwr_status or tick-log fields.
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

enum OrderKind { OrderInitial, OrderPush, OrderAction, OrderMove, OrderHalt, OrderTarget, OrderIssue, OrderKinds };
enum OrderTrigger { OrderNone, OrderEnter, OrderPeriodic, OrderLayout, OrderRelayout };
typedef struct OrderEvent {
    uint32_t battle, tick, unit, alliance, ai, kind, type, caller, origin, target, trigger, members;
    float x,z;
} OrderEvent;
#define ORDER_EVENT_CAPACITY 32768u
#define ORDER_STREAM_VERSION 1u
typedef struct OrderStream {
    uint32_t version;
    volatile LONG read, written, dropped, faults, battles;
    OrderEvent events[ORDER_EVENT_CAPACITY];
} OrderStream;
static inline void order_stream_name(wchar_t name[64], DWORD pid) {
    swprintf_s(name,64,L"Local\\Kntwr.UnitOrders.v1.%lu",(unsigned long)pid);
}
static inline OrderStream* order_stream_open(DWORD pid, HANDLE* owner) {
    BOOL create=owner!=NULL;
    wchar_t name[64];
    order_stream_name(name,pid);
    HANDLE h=create ? CreateFileMappingW(INVALID_HANDLE_VALUE,NULL,PAGE_READWRITE,0,sizeof(OrderStream),name) :
                      OpenFileMappingW(FILE_MAP_WRITE,FALSE,name);
    if (!h) return NULL;
    if (create && GetLastError()==ERROR_ALREADY_EXISTS) { CloseHandle(h); return NULL; }
    OrderStream* p=(OrderStream*)MapViewOfFile(h,FILE_MAP_WRITE,0,0,sizeof(OrderStream));
    if (p && create) { *owner=h; p->version=ORDER_STREAM_VERSION; }
    else CloseHandle(h);
    if (p && p->version!=ORDER_STREAM_VERSION) { UnmapViewOfFile(p); return NULL; }
    return p;
}
