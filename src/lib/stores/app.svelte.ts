// @agent-context: the app shell store (Svelte 5 runes singleton). The free edition
// is TRUST-only, so the store holds just the active tab. There is no entitlement
// concept here: Govern, Precision, and Observe ship in INDEX Pro, not this build.

export type Tab = 'trust';

class AppStore {
  tab = $state<Tab>('trust');
}

export const appStore = new AppStore();
