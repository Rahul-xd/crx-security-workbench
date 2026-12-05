const KEY_PREFIX = "crx_wb_";
const memoryFallback = new Map();

let localStorageChecked = false;
let localStorageUsable = false;

function probeLocalStorage() {
  if (localStorageChecked) return localStorageUsable;
  localStorageChecked = true;

  try {
    if (typeof globalThis === "undefined" || !globalThis.localStorage) {
      localStorageUsable = false;
      return false;
    }
    const testKey = `${KEY_PREFIX}__probe__`;
    globalThis.localStorage.setItem(testKey, "1");
    globalThis.localStorage.removeItem(testKey);
    localStorageUsable = true;
  } catch {
    localStorageUsable = false;
  }

  return localStorageUsable;
}

function prefixKey(key) {
  return `${KEY_PREFIX}${String(key)}`;
}

export function isLocalStorageAvailable() {
  return probeLocalStorage();
}

export function storageGet(key, fallback = null) {
  const fullKey = prefixKey(key);

  if (probeLocalStorage()) {
    try {
      const value = globalThis.localStorage.getItem(fullKey);
      return value !== null ? value : fallback;
    } catch {
      localStorageUsable = false;
    }
  }

  return memoryFallback.has(fullKey) ? memoryFallback.get(fullKey) : fallback;
}

export function storageSet(key, value) {
  const fullKey = prefixKey(key);
  const serialized = String(value);

  if (probeLocalStorage()) {
    try {
      globalThis.localStorage.setItem(fullKey, serialized);
      memoryFallback.set(fullKey, serialized);
      return true;
    } catch {
      localStorageUsable = false;
    }
  }

  memoryFallback.set(fullKey, serialized);
  return false;
}

export function storageRemove(key) {
  const fullKey = prefixKey(key);

  if (probeLocalStorage()) {
    try {
      globalThis.localStorage.removeItem(fullKey);
    } catch {
      localStorageUsable = false;
    }
  }

  memoryFallback.delete(fullKey);
}

export function storageGetJson(key, fallback = null) {
  const raw = storageGet(key, null);
  if (raw === null) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

export function storageSetJson(key, value) {
  try {
    return storageSet(key, JSON.stringify(value));
  } catch {
    return false;
  }
}