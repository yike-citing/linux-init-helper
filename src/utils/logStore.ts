import { useCallback, useSyncExternalStore } from "react";
import type { LogEventPayload } from "../types";

export type LogEntry = LogEventPayload;

const MAX_LOGS_PER_TAB = 800;
const FLUSH_INTERVAL_MS = 80;
const EMPTY_LOGS: LogEntry[] = Object.freeze([]) as unknown as LogEntry[];

const snapshots = new Map<string, LogEntry[]>();
const pendingBuffers = new Map<string, LogEntry[]>();
const dirtyTabs = new Set<string>();
const tabListeners = new Map<string, Set<() => void>>();

let flushTimer: ReturnType<typeof setTimeout> | null = null;

function notifyTab(tabId: string): void {
  const listeners = tabListeners.get(tabId);
  if (!listeners || listeners.size === 0) return;
  listeners.forEach((cb) => {
    try {
      cb();
    } catch {
      // ignore subscriber errors
    }
  });
}

function flushPending(): void {
  flushTimer = null;
  if (dirtyTabs.size === 0) return;

  const toNotify = Array.from(dirtyTabs);
  dirtyTabs.clear();

  for (const tabId of toNotify) {
    const incoming = pendingBuffers.get(tabId);
    if (!incoming || incoming.length === 0) continue;
    pendingBuffers.delete(tabId);

    const prev = snapshots.get(tabId) || EMPTY_LOGS;
    const total = prev.length + incoming.length;
    let next: LogEntry[];
    if (total <= MAX_LOGS_PER_TAB) {
      next = prev.length === 0 ? incoming.slice() : prev.concat(incoming);
    } else if (incoming.length >= MAX_LOGS_PER_TAB) {
      next = incoming.slice(incoming.length - MAX_LOGS_PER_TAB);
    } else {
      const keepFromPrev = MAX_LOGS_PER_TAB - incoming.length;
      next = prev.slice(prev.length - keepFromPrev).concat(incoming);
    }
    snapshots.set(tabId, next);
    notifyTab(tabId);
  }
}

function scheduleFlush(): void {
  if (flushTimer !== null) return;
  flushTimer = setTimeout(flushPending, FLUSH_INTERVAL_MS);
}

export const logStore = {
  appendLog(tabId: string, entry: LogEntry): void {
    if (!tabId) return;
    let buf = pendingBuffers.get(tabId);
    if (!buf) {
      buf = [];
      pendingBuffers.set(tabId, buf);
    }
    buf.push(entry);
    // Keep pending buffer bounded under extreme bursts
    if (buf.length > MAX_LOGS_PER_TAB * 2) {
      pendingBuffers.set(tabId, buf.slice(buf.length - MAX_LOGS_PER_TAB));
    }
    dirtyTabs.add(tabId);
    scheduleFlush();
  },

  clearTabLogs(tabId: string): void {
    if (!tabId) return;
    pendingBuffers.delete(tabId);
    dirtyTabs.delete(tabId);
    snapshots.delete(tabId);
    notifyTab(tabId);
  },

  removeTabLogs(tabId: string): void {
    if (!tabId) return;
    pendingBuffers.delete(tabId);
    dirtyTabs.delete(tabId);
    snapshots.delete(tabId);
    notifyTab(tabId);
  },

  getTabLogs(tabId: string | undefined): LogEntry[] {
    if (!tabId) return EMPTY_LOGS;
    return snapshots.get(tabId) ?? EMPTY_LOGS;
  },

  subscribeTabLogs(
    tabId: string | undefined,
    listener: () => void
  ): () => void {
    if (!tabId) return () => {};
    let set = tabListeners.get(tabId);
    if (!set) {
      set = new Set();
      tabListeners.set(tabId, set);
    }
    set.add(listener);
    return () => {
      const current = tabListeners.get(tabId);
      if (!current) return;
      current.delete(listener);
      if (current.size === 0) {
        tabListeners.delete(tabId);
      }
    };
  },

  flushNow(): void {
    if (flushTimer !== null) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    flushPending();
  },
};

const getServerLogsSnapshot = (): LogEntry[] => EMPTY_LOGS;

export function useTabLogs(tabId: string | undefined): LogEntry[] {
  const subscribe = useCallback(
    (onStoreChange: () => void) =>
      logStore.subscribeTabLogs(tabId, onStoreChange),
    [tabId]
  );
  const getSnapshot = useCallback(() => logStore.getTabLogs(tabId), [tabId]);
  return useSyncExternalStore(subscribe, getSnapshot, getServerLogsSnapshot);
}
