import { definePanel } from '../../contract'

export default definePanel({
  id: 'attacker-memory',
  load: () => import('./Panel'),
  status: async (subject) => (await import('./status')).status(subject),
})
