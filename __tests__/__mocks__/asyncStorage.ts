// In-memory mock of @react-native-async-storage/async-storage for Jest.
const _store = new Map<string, string>();

const AsyncStorage = {
  async getItem(key: string): Promise<string | null> {
    return _store.has(key) ? (_store.get(key) as string) : null;
  },
  async setItem(key: string, value: string): Promise<void> {
    _store.set(key, value);
  },
  async removeItem(key: string): Promise<void> {
    _store.delete(key);
  },
  async clear(): Promise<void> {
    _store.clear();
  },
  // Test-only helper to reset between cases.
  __reset(): void {
    _store.clear();
  },
};

export default AsyncStorage;
module.exports = AsyncStorage;
module.exports.default = AsyncStorage;
