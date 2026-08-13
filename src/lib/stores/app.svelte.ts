// @agent-context: the app shell store (Svelte 5 runes singleton). Every pillar is
// available immediately; the shell only tracks the active tab.

export type Tab = 'trust' | 'govern' | 'precision' | 'observe';

class AppStore {
  tab = $state<Tab>('trust');
}

export const appStore = new AppStore();
