import type { SavedReportMeta } from "@/types/audit";

const DB_NAME = "codeguard_ai_db";
const STORE_NAME = "audits";
const DB_VERSION = 1;
const FALLBACK_KEY = "codeguard_history_v1";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB unavailable"));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function loadHistoryEntries(): Promise<SavedReportMeta[]> {
  try {
    const db = await openDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const store = tx.objectStore(STORE_NAME);
      const req = store.getAll();
      req.onsuccess = () => {
        const items = (req.result as SavedReportMeta[]) ?? [];
        items.sort(
          (a, b) =>
            new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
        );
        resolve(items.slice(0, 20));
      };
      req.onerror = () => reject(req.error);
    });
  } catch {
    try {
      const raw = localStorage.getItem(FALLBACK_KEY);
      return raw ? (JSON.parse(raw) as SavedReportMeta[]) : [];
    } catch {
      return [];
    }
  }
}

export async function saveHistoryEntry(entry: SavedReportMeta): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).put(entry);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // Fallback to localStorage without files if IDB is blocked
    try {
      const raw = localStorage.getItem(FALLBACK_KEY);
      const prev = raw ? (JSON.parse(raw) as SavedReportMeta[]) : [];
      const slim = { ...entry, files: undefined };
      const next = [slim, ...prev.filter((i) => i.id !== entry.id)].slice(0, 10);
      localStorage.setItem(FALLBACK_KEY, JSON.stringify(next));
    } catch {
      // Ignore quota errors
    }
  }
}

export async function deleteHistoryEntry(id: string): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    try {
      const raw = localStorage.getItem(FALLBACK_KEY);
      const prev = raw ? (JSON.parse(raw) as SavedReportMeta[]) : [];
      localStorage.setItem(
        FALLBACK_KEY,
        JSON.stringify(prev.filter((i) => i.id !== id))
      );
    } catch {
      // Ignore
    }
  }
}

export async function clearAllHistory(): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    try {
      localStorage.removeItem(FALLBACK_KEY);
    } catch {
      // Ignore
    }
  }
}
